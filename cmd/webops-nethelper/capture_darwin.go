//go:build darwin

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func bpfWordAlign(x int) int {
	return (x + 3) &^ 3
}

func bpfIoctl(fd int, req uintptr, arg unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

func openBPFDevice() (int, error) {
	var lastErr error
	for i := 0; i < 256; i++ {
		dev := fmt.Sprintf("/dev/bpf%d", i)
		fd, err := syscall.Open(dev, syscall.O_RDONLY, 0)
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, syscall.EBUSY) {
			lastErr = err
			continue
		}
		if errors.Is(err, syscall.ENOENT) {
			break
		}
		lastErr = err
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return -1, fmt.Errorf("open %s (requires root/sudo or access_bpf group): %w", dev, err)
		}
	}
	if lastErr != nil {
		return -1, fmt.Errorf("open macOS /dev/bpf*: %w", lastErr)
	}
	return -1, fmt.Errorf("no available /dev/bpf device found on macOS")
}

func pickDefaultDarwinIface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "en0"
	}
	hasGlobalAddr := func(ifi net.Interface) bool {
		addrs, aerr := ifi.Addrs()
		if aerr != nil {
			return false
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				return true
			}
		}
		return false
	}
	// Prefer en0 if UP with a routable address
	for _, ifi := range ifaces {
		if ifi.Name == "en0" && (ifi.Flags&net.FlagUp) != 0 && hasGlobalAddr(ifi) {
			return ifi.Name
		}
	}
	// Otherwise first UP non-loopback interface with a non-link-local address
	for _, ifi := range ifaces {
		if (ifi.Flags&net.FlagUp) != 0 && (ifi.Flags&net.FlagLoopback) == 0 && hasGlobalAddr(ifi) {
			return ifi.Name
		}
	}
	// Fallback: any UP non-loopback interface
	for _, ifi := range ifaces {
		if (ifi.Flags&net.FlagUp) != 0 && (ifi.Flags&net.FlagLoopback) == 0 {
			return ifi.Name
		}
	}
	return "lo0"
}

func runCapture(args []string) error {
	iface := "any"
	snaplen := 1600
	maxPkts := 2000
	maxDur := 60
	excludeSSH := true
	bpfRaw := ""
	netnsPID := 0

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

	if netnsPID > 0 {
		return fmt.Errorf("container network namespace capture (--netns-pid) is only supported on Linux")
	}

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

	if iface == "" || iface == "any" {
		iface = pickDefaultDarwinIface()
	}
	if len(iface) >= 16 {
		return fmt.Errorf("interface name %q exceeds macOS IFNAMSIZ (15)", iface)
	}
	if _, err := net.InterfaceByName(iface); err != nil {
		return fmt.Errorf("interface %q not found: %w", iface, err)
	}

	filter := newCaptureFilter(excludeSSH, os.Getenv("SSH_CONNECTION"), bpfRaw)

	fd, err := openBPFDevice()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	// Set BPF read buffer length before binding interface
	bufLen := uint32(65536)
	_ = bpfIoctl(fd, syscall.BIOCSBLEN, unsafe.Pointer(&bufLen))

	// Bind BPF device to target interface (struct ifreq: 16-byte ifr_name + 16-byte union)
	var ifr [32]byte
	copy(ifr[:15], iface)
	if err := bpfIoctl(fd, syscall.BIOCSETIF, unsafe.Pointer(&ifr[0])); err != nil {
		return fmt.Errorf("BIOCSETIF(%s): %w", iface, err)
	}

	// Query actual kernel-assigned buffer length
	if err := bpfIoctl(fd, syscall.BIOCGBLEN, unsafe.Pointer(&bufLen)); err != nil || bufLen < 4096 {
		bufLen = 65536
	}

	// Deliver packets immediately & include locally transmitted packets
	one := uint32(1)
	_ = bpfIoctl(fd, syscall.BIOCIMMEDIATE, unsafe.Pointer(&one))
	_ = bpfIoctl(fd, syscall.BIOCSSEESENT, unsafe.Pointer(&one))

	// Best-effort promiscuous mode (ignored on loopback/utun where unsupported)
	if !strings.HasPrefix(iface, "lo") && !strings.HasPrefix(iface, "utun") {
		_ = bpfIoctl(fd, syscall.BIOCPROMISC, nil)
	}

	// Read actual link-layer type (DLT_EN10MB=1 for en*, DLT_NULL=0 for lo0/utun*, DLT_RAW=12)
	var linkType uint32 = 1
	_ = bpfIoctl(fd, syscall.BIOCGDLT, unsafe.Pointer(&linkType))

	// Short read timeout so SIGTERM and maxDur are honored responsively
	tv := syscall.Timeval{Sec: 0, Usec: 250000}
	_ = bpfIoctl(fd, syscall.BIOCSRTIMEOUT, unsafe.Pointer(&tv))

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

	buf := make([]byte, bufLen)
	deadline := time.Now().Add(time.Duration(maxDur) * time.Second)
	count := 0

	for count < maxPkts && time.Now().Before(deadline) {
		select {
		case <-sigCh:
			return nil
		default:
		}

		n, rerr := syscall.Read(fd, buf)
		if rerr != nil {
			if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) || errors.Is(rerr, syscall.EINTR) {
				continue
			}
			return nil
		}
		if n <= 0 {
			continue
		}

		off := 0
		for off+syscall.SizeofBpfHdr <= n && count < maxPkts && time.Now().Before(deadline) {
			hdr := (*syscall.BpfHdr)(unsafe.Pointer(&buf[off]))
			hdrLen := int(hdr.Hdrlen)
			capLen := int(hdr.Caplen)
			dataLen := int(hdr.Datalen)
			if hdrLen < syscall.SizeofBpfHdr || capLen < 0 || off+hdrLen+capLen > n {
				break
			}
			frame := buf[off+hdrLen : off+hdrLen+capLen]
			nextOff := off + bpfWordAlign(hdrLen+capLen)
			if nextOff <= off {
				break
			}
			off = nextOff

			if !filter.allowLinkType(frame, linkType) {
				continue
			}

			writeLen := len(frame)
			if writeLen > snaplen {
				writeLen = snaplen
			}
			origLen := dataLen
			if origLen < writeLen {
				origLen = writeLen
			}

			sec := uint32(hdr.Tstamp.Sec)
			usec := uint32(hdr.Tstamp.Usec)
			if sec == 0 {
				now := time.Now()
				sec = uint32(now.Unix())
				usec = uint32(now.Nanosecond() / 1000)
			}

			var phdr [16]byte
			binary.LittleEndian.PutUint32(phdr[0:4], sec)
			binary.LittleEndian.PutUint32(phdr[4:8], usec)
			binary.LittleEndian.PutUint32(phdr[8:12], uint32(writeLen))
			binary.LittleEndian.PutUint32(phdr[12:16], uint32(origLen))

			if _, err := out.Write(phdr[:]); err != nil {
				return nil
			}
			if _, err := out.Write(frame[:writeLen]); err != nil {
				return nil
			}
			count++
		}
		if err := out.Flush(); err != nil {
			return nil
		}
	}
	return nil
}
