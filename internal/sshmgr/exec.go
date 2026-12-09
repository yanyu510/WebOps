package sshmgr

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"webops/internal/model"
)

type TaskEvent struct {
	Type       string                 `json:"type"` // host_start, host_output, host_steps, host_done, task_done
	TaskID     string                 `json:"taskId"`
	HostID     string                 `json:"hostId,omitempty"`
	Chunk      string                 `json:"chunk,omitempty"`
	Steps      []model.TaskStepResult `json:"steps,omitempty"`
	HostResult *model.TaskHostResult  `json:"hostResult,omitempty"`
	TaskStatus string                 `json:"taskStatus,omitempty"`
	SuccessNum int                    `json:"successNum,omitempty"`
	FailedNum  int                    `json:"failedNum,omitempty"`
}

type TaskHub struct {
	mu   sync.RWMutex
	subs map[string]map[chan TaskEvent]struct{}
}

func NewTaskHub() *TaskHub {
	return &TaskHub{
		subs: make(map[string]map[chan TaskEvent]struct{}),
	}
}

func (h *TaskHub) Subscribe(taskID string) (chan TaskEvent, func()) {
	ch := make(chan TaskEvent, 128)
	h.mu.Lock()
	if h.subs[taskID] == nil {
		h.subs[taskID] = make(map[chan TaskEvent]struct{})
	}
	h.subs[taskID][ch] = struct{}{}
	h.mu.Unlock()
	unsub := func() {
		h.mu.Lock()
		if m, ok := h.subs[taskID]; ok {
			delete(m, ch)
			if len(m) == 0 {
				delete(h.subs, taskID)
			}
		}
		h.mu.Unlock()
	}
	return ch, unsub
}

func (h *TaskHub) Publish(ev TaskEvent) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch := range h.subs[ev.TaskID] {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (m *Manager) RunBatchTask(
	task *model.TaskRun,
	hosts []*model.Host,
	concurrency int,
	timeoutSec int,
	useSudo bool,
	hub *TaskHub,
) {
	if concurrency <= 0 {
		concurrency = 10
	}
	if timeoutSec <= 0 {
		timeoutSec = 300
	}
	if concurrency > len(hosts) && len(hosts) > 0 {
		concurrency = len(hosts)
	}

	parsedSteps := SplitScriptSteps(task.Command)
	execScript := task.Command
	if len(parsedSteps) > 0 {
		execScript = BuildStepTrackedScript(parsedSteps)
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	successNum := 0
	failedNum := 0

	for _, host := range hosts {
		wg.Add(1)
		go func(h *model.Host) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			initSteps := make([]model.TaskStepResult, len(parsedSteps))
			copy(initSteps, parsedSteps)

			started := time.Now().UTC()
			hr := model.TaskHostResult{
				TaskID:    task.ID,
				HostID:    h.ID,
				HostName:  h.Name,
				HostAddr:  fmt.Sprintf("%s:%d", h.Host, h.Port),
				Status:    "running",
				Steps:     initSteps,
				StartedAt: &started,
			}
			_ = m.store.UpdateTaskHostResult(&hr)
			hub.Publish(TaskEvent{Type: "host_start", TaskID: task.ID, HostID: h.ID, HostResult: &hr})

			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
			defer cancel()

			var outBuilder strings.Builder
			var outMu sync.Mutex

			tracker := newStepStreamTracker(
				initSteps,
				func(cleanChunk string) {
					outMu.Lock()
					if outBuilder.Len() < 512*1024 { // Cap stored output at 512KB per host
						outBuilder.WriteString(cleanChunk)
					}
					outMu.Unlock()
					hub.Publish(TaskEvent{
						Type:   "host_output",
						TaskID: task.ID,
						HostID: h.ID,
						Chunk:  cleanChunk,
					})
				},
				func(stepsSnap []model.TaskStepResult) {
					hub.Publish(TaskEvent{
						Type:   "host_steps",
						TaskID: task.ID,
						HostID: h.ID,
						Steps:  stepsSnap,
					})
				},
			)

			exitCode, runErr := m.execStreaming(ctx, h, execScript, useSudo, tracker.FeedStdout, tracker.FeedStderr)
			finalSteps := tracker.Finalize(exitCode, runErr)

			finished := time.Now().UTC()
			hr.FinishedAt = &finished
			hr.DurationMs = finished.Sub(started).Milliseconds()
			hr.ExitCode = exitCode
			hr.Output = outBuilder.String()
			hr.Steps = finalSteps
			if runErr != nil {
				hr.Status = "failed"
				hr.Error = runErr.Error()
				mu.Lock()
				failedNum++
				mu.Unlock()
			} else {
				hr.Status = "success"
				mu.Lock()
				successNum++
				mu.Unlock()
			}
			_ = m.store.UpdateTaskHostResult(&hr)
			hub.Publish(TaskEvent{Type: "host_done", TaskID: task.ID, HostID: h.ID, HostResult: &hr})
		}(host)
	}

	wg.Wait()

	finalStatus := "completed"
	if failedNum == len(hosts) && len(hosts) > 0 {
		finalStatus = "failed"
	} else if failedNum > 0 {
		finalStatus = "partial_failed"
	}
	_ = m.store.FinishTaskRun(task.ID, finalStatus, successNum, failedNum)
	hub.Publish(TaskEvent{
		Type:       "task_done",
		TaskID:     task.ID,
		TaskStatus: finalStatus,
		SuccessNum: successNum,
		FailedNum:  failedNum,
	})
}

func (m *Manager) execStreaming(ctx context.Context, host *model.Host, command string, useSudo bool, onStdout func(string), onStderr func(string)) (int, error) {
	client, err := m.GetClient(ctx, host)
	if err != nil {
		return -1, err
	}
	sess, err := client.NewSession()
	if err != nil {
		m.Invalidate(host.ID)
		client, err = m.GetClient(ctx, host)
		if err != nil {
			return -1, err
		}
		sess, err = client.NewSession()
		if err != nil {
			return -1, err
		}
	}
	defer sess.Close()

	wrappedCmd, stdinData := m.prepareSudoCommand(host, command, useSudo)
	if stdinData != "" {
		sess.Stdin = strings.NewReader(stdinData)
	}

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return -1, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return -1, err
	}

	if err := sess.Start(wrappedCmd); err != nil {
		return -1, err
	}

	var readWG sync.WaitGroup
	streamReader := func(r io.Reader, cb func(string)) {
		defer readWG.Done()
		br := bufio.NewReaderSize(r, 4096)
		buf := make([]byte, 4096)
		for {
			n, rerr := br.Read(buf)
			if n > 0 && cb != nil {
				cb(string(buf[:n]))
			}
			if rerr != nil {
				return
			}
		}
	}

	readWG.Add(2)
	go streamReader(stdout, onStdout)
	go streamReader(stderr, onStderr)

	waitDone := make(chan error, 1)
	go func() {
		readWG.Wait()
		waitDone <- sess.Wait()
	}()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		return -1, ctx.Err()
	case werr := <-waitDone:
		if werr != nil {
			var exitErr *ssh.ExitError
			if errors.As(werr, &exitErr) {
				return exitErr.ExitStatus(), werr
			}
			return -1, werr
		}
		return 0, nil
	}
}
