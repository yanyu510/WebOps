//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"
)

func openCTNetlinkSocket() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, nlProtocolNetfilter)
	if err != nil {
		return -1, fmt.Errorf("open NETLINK_NETFILTER socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	tv := syscall.Timeval{Sec: 5, Usec: 0}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("bind NETLINK_NETFILTER socket: %w", err)
	}
	return fd, nil
}

func ctNetlinkSendRecvAck(fd int, msg []byte) error {
	dst := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, msg, 0, dst); err != nil {
		return fmt.Errorf("netlink send: %w", err)
	}
	buf := make([]byte, 64*1024)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return fmt.Errorf("netlink recv: %w", err)
		}
		if n < 16 {
			return fmt.Errorf("short netlink response (%d bytes)", n)
		}
		off := 0
		for off+16 <= n {
			msgLen := int(binary.NativeEndian.Uint32(buf[off : off+4]))
			msgType := binary.NativeEndian.Uint16(buf[off+4 : off+6])
			if msgLen < 16 || off+msgLen > n {
				break
			}
			if msgType == nlMsgError && msgLen >= 20 {
				errCode := int32(binary.NativeEndian.Uint32(buf[off+16 : off+20]))
				if errCode == 0 {
					return nil
				}
				return syscall.Errno(-errCode)
			}
			if msgType == nlMsgDone {
				return nil
			}
			off += nlaAlign(msgLen)
		}
	}
}

func ctNetlinkDumpFamily(fd int, seq uint32, family uint8, maxLines int, lines *[]string) (truncated bool, err error) {
	req := buildCTDumpMessage(seq, family)
	dst := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, req, 0, dst); err != nil {
		return false, fmt.Errorf("netlink dump send: %w", err)
	}
	buf := make([]byte, 128*1024)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return truncated, fmt.Errorf("netlink dump recv: %w", err)
		}
		if n < 16 {
			break
		}
		off := 0
		for off+16 <= n {
			msgLen := int(binary.NativeEndian.Uint32(buf[off : off+4]))
			msgType := binary.NativeEndian.Uint16(buf[off+4 : off+6])
			if msgLen < 16 || off+msgLen > n {
				break
			}
			switch msgType {
			case nlMsgDone:
				return truncated, nil
			case nlMsgError:
				if msgLen >= 20 {
					errCode := int32(binary.NativeEndian.Uint32(buf[off+16 : off+20]))
					if errCode == 0 {
						return truncated, nil
					}
					return truncated, syscall.Errno(-errCode)
				}
				return truncated, nil
			case nlMsgNoop:
			default:
				if (msgType>>8) == nfnlSubsysCTNetlink && msgLen >= 20 {
					if maxLines > 0 && len(*lines) >= maxLines {
						truncated = true
					} else if entry, ok := decodeCTNetlinkPayload(buf[off+16 : off+msgLen]); ok {
						*lines = append(*lines, formatCTCanonicalLine(entry))
					}
				}
			}
			off += nlaAlign(msgLen)
		}
	}
	return truncated, nil
}

func runConntrack() error {
	var req ctHelperRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	fd, err := openCTNetlinkSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "", "dump":
		maxEntries := req.MaxEntries
		if maxEntries <= 0 || maxEntries > 20000 {
			maxEntries = 6000
		}
		var lines []string
		trunc4, err4 := ctNetlinkDumpFamily(fd, 1, ctAFInet, maxEntries, &lines)
		if err4 != nil {
			return fmt.Errorf("ctnetlink ipv4 dump: %w", err4)
		}
		trunc6 := false
		if !trunc4 && len(lines) < maxEntries {
			// Best-effort IPv6 dump; ignore EAFNOSUPPORT/ENOENT if nf_conntrack_ipv6 isn't loaded
			t6, err6 := ctNetlinkDumpFamily(fd, 2, ctAFInet6, maxEntries, &lines)
			if err6 == nil {
				trunc6 = t6
			}
		}
		return writeJSON(ctHelperResponse{
			OK:        true,
			Lines:     lines,
			Count:     len(lines),
			Truncated: trunc4 || trunc6,
		})

	case "delete":
		if len(req.Entries) == 0 {
			return fmt.Errorf("no entries to delete")
		}
		resp := ctHelperResponse{}
		for i, tup := range req.Entries {
			msg, err := buildCTDeleteMessage(uint32(i+1), tup)
			if err != nil {
				resp.Failed++
				resp.Errors = append(resp.Errors, err.Error())
				continue
			}
			if err := ctNetlinkSendRecvAck(fd, msg); err != nil {
				resp.Failed++
				resp.Errors = append(resp.Errors, fmt.Sprintf("%s %s->%s: %v", tup.Protocol, tup.OrigSrc, tup.OrigDst, err))
			} else {
				resp.Deleted++
			}
		}
		resp.OK = resp.Failed == 0 && resp.Deleted > 0
		return writeJSON(resp)

	case "update":
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		if mode == "" {
			mode = "update"
		}
		if mode == "replace" {
			if req.Target == nil {
				return fmt.Errorf("missing target tuple")
			}
			delMsg, err := buildCTDeleteMessage(1, *req.Target)
			if err != nil {
				return err
			}
			if err := ctNetlinkSendRecvAck(fd, delMsg); err != nil {
				return fmt.Errorf("delete old entry failed: %w", err)
			}
			createMsg, err := buildCTCreateMessage(2, req)
			if err != nil {
				return err
			}
			if err := ctNetlinkSendRecvAck(fd, createMsg); err != nil {
				return fmt.Errorf("create replacement entry failed: %w", err)
			}
			return writeJSON(ctHelperResponse{OK: true, Updated: 1})
		}

		updMsg, err := buildCTUpdateMessage(1, req)
		if err != nil {
			return err
		}
		if err := ctNetlinkSendRecvAck(fd, updMsg); err != nil {
			return fmt.Errorf("update entry failed: %w", err)
		}
		return writeJSON(ctHelperResponse{OK: true, Updated: 1})

	default:
		return fmt.Errorf("unknown conntrack action: %s", req.Action)
	}
}
