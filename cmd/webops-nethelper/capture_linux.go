//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

func ntohs(v uint16) uint16 {
	return htons(v)
}

func runCapture(args []string) error {
	iface := "any"
	snaplen := 1600
	maxPkts := 2000
	maxDur := 60
	excludeSSH := true
	bpfRaw := ""
	netnsPID := 0

	// Support optional leading --netns-pid <pid> flag to enter container network namespace directly without nsenter
	pos := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "--netns-pid" && i+1 < len(args) {
			netnsPID, _ = strconv.Atoi(args[i+1])
			i++
			continue
		}
		pos = append(pos, args[i])
	}
	args = pos

	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		iface = strings.TrimSpace(args[0])
	}
	if len(args) > 1 {
		if v, err := strconv.Atoi(args[1]); err == nil && v > 0 {
			snaplen = v
		}
	}
	if len(args) > 2 {
		if v, err := strconv.Atoi(args[2]); err == nil && v > 0 {
			maxPkts = v
		}
	}
	if len(args) > 3 {
		if v, err := strconv.Atoi(args[3]); err == nil && v > 0 {
			maxDur = v
		}
	}
	if len(args) > 4 {
		excludeSSH = args[4] == "1" || strings.EqualFold(args[4], "true")
	}
	if len(args) > 5 {
		bpfRaw = args[5]
	}

	if netnsPID > 0 {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		nsPath := fmt.Sprintf("/proc/%d/ns/net", netnsPID)
		nsFD, err := syscall.Open(nsPath, syscall.O_RDONLY, 0)
		if err != nil {
			return fmt.Errorf("open container netns %s (requires root): %w", nsPath, err)
		}
		const cloneNewNet = 0x40000000
		_, _, errno := syscall.Syscall(sysSetns, uintptr(nsFD), uintptr(cloneNewNet), 0)
		_ = syscall.Close(nsFD)
		if errno != 0 {
			return fmt.Errorf("setns(%s): %w", nsPath, errno)
		}
	}

	filter := newCaptureFilter(excludeSSH, os.Getenv("SSH_CONNECTION"), bpfRaw)

	isAny := iface == "" || iface == "any"
	proto := int(htons(syscall.ETH_P_ALL))
	sockType := syscall.SOCK_RAW
	linkType := uint32(1) // LINKTYPE_ETHERNET
	if isAny {
		sockType = syscall.SOCK_DGRAM
		linkType = 276 // LINKTYPE_LINUX_SLL2 (preserves interface index for bridge/veth separation)
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, sockType, proto)
	if err != nil {
		return fmt.Errorf("open AF_PACKET raw socket (requires root/CAP_NET_RAW): %w", err)
	}
	defer syscall.Close(fd)

	if !isAny {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return fmt.Errorf("interface %q not found: %w", iface, err)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{
			Protocol: htons(syscall.ETH_P_ALL),
			Ifindex:  ifi.Index,
		}); err != nil {
			return fmt.Errorf("bind interface %q: %w", iface, err)
		}
	}

	// Set short recv timeout so SIGTERM and maxDur are honored responsively
	tv := syscall.Timeval{Sec: 0, Usec: 250000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	out := bufio.NewWriterSize(os.Stdout, 32*1024)
	// Standard libpcap Global Header (little-endian, v2.4)
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], uint32(snaplen))
	binary.LittleEndian.PutUint32(ghdr[20:24], linkType)
	if _, err := out.Write(ghdr[:]); err != nil {
		return err
	}
	if err := out.Flush(); err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	buf := make([]byte, 65536)
	frameBuf := make([]byte, 20+65536)
	deadline := time.Now().Add(time.Duration(maxDur) * time.Second)
	count := 0

	for count < maxPkts && time.Now().Before(deadline) {
		select {
		case <-sigCh:
			return nil
		default:
		}

		n, from, rerr := syscall.Recvfrom(fd, buf, 0)
		if rerr != nil {
			if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) || errors.Is(rerr, syscall.EINTR) {
				continue
			}
			return nil
		}
		if n <= 0 {
			continue
		}

		var frame []byte
		if isAny {
			var pkttype uint8
			var hatype, protoH uint16
			var ifindex uint32
			var halen uint8
			var ha [8]byte
			if sll, ok := from.(*syscall.SockaddrLinklayer); ok {
				pkttype = sll.Pkttype
				hatype = sll.Hatype
				protoH = ntohs(sll.Protocol)
				if sll.Ifindex > 0 {
					ifindex = uint32(sll.Ifindex)
				}
				hl := int(sll.Halen)
				if hl > 8 {
					hl = 8
				}
				halen = uint8(hl)
				copy(ha[:], sll.Addr[:hl])
			}
			// Standard 20-byte LINKTYPE_LINUX_SLL2 header (DLT 276)
			binary.BigEndian.PutUint16(frameBuf[0:2], protoH)
			binary.BigEndian.PutUint16(frameBuf[2:4], 0)
			binary.BigEndian.PutUint32(frameBuf[4:8], ifindex)
			binary.BigEndian.PutUint16(frameBuf[8:10], hatype)
			frameBuf[10] = pkttype
			frameBuf[11] = halen
			copy(frameBuf[12:20], ha[:])
			copy(frameBuf[20:20+n], buf[:n])
			frame = frameBuf[:20+n]
		} else {
			frame = buf[:n]
		}

		if !filter.allowLinkType(frame, linkType) {
			continue
		}

		origLen := len(frame)
		capLen := origLen
		if capLen > snaplen {
			capLen = snaplen
		}
		now := time.Now()
		var phdr [16]byte
		binary.LittleEndian.PutUint32(phdr[0:4], uint32(now.Unix()))
		binary.LittleEndian.PutUint32(phdr[4:8], uint32(now.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(phdr[8:12], uint32(capLen))
		binary.LittleEndian.PutUint32(phdr[12:16], uint32(origLen))

		if _, err := out.Write(phdr[:]); err != nil {
			return nil
		}
		if _, err := out.Write(frame[:capLen]); err != nil {
			return nil
		}
		if err := out.Flush(); err != nil {
			return nil
		}
		count++
	}
	return nil
}
