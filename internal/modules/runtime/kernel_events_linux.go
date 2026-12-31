package runtime

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// listenFirst lets the calling goroutine run ahead of ordinary programs. It
// has to read a program before that ends. Without the right to do so, nothing changes.
func listenFirst() (done func()) {
	runtime.LockOSThread()
	tid := unix.Gettid()
	before, err := unix.Getpriority(unix.PRIO_PROCESS, tid) // the kernel returns 20 minus the value
	if err != nil || unix.Setpriority(unix.PRIO_PROCESS, tid, -15) != nil {
		return runtime.UnlockOSThread
	}
	return func() {
		_ = unix.Setpriority(unix.PRIO_PROCESS, tid, 20-before)
		runtime.UnlockOSThread()
	}
}

type connectorFeed struct {
	fd     int
	port   uint32
	pid    uint32 // of the latest exec
	target uint32 // of the latest attach
	tracer uint32
	buffer [512]byte
}

func openKernelFeed() (kernelFeed, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_CONNECTOR)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		return nil, err
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	nl, valid := addr.(*unix.SockaddrNetlink)
	if !valid || nl.Pid == 0 {
		return nil, unix.EINVAL
	}
	f := &connectorFeed{fd: fd, port: nl.Pid}
	if err = f.control(true); err != nil {
		return nil, err
	}
	ok = true
	return f, nil
}

func (f *connectorFeed) control(listen bool) error {
	packet := processSubscription(f.port, listen)
	return unix.Sendto(f.fd, packet[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func (f *connectorFeed) started() uint32                 { return f.pid }
func (f *connectorFeed) attach() (tracer, target uint32) { return f.tracer, f.target }

func (f *connectorFeed) close() {
	_ = f.control(false)
	_ = unix.Close(f.fd)
}

func (f *connectorFeed) next() kernelSignal {
	// #nosec G115 -- the kernel returns descriptors as a C int, so this one fits.
	poll := [1]unix.PollFd{{Fd: int32(f.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(poll[:], 200)
	if err == unix.EINTR || err == nil && n == 0 {
		return idle
	}
	if err != nil || poll[0].Revents&(unix.POLLNVAL|unix.POLLHUP) != 0 {
		return streamClosed
	}
	n, from, err := unix.Recvfrom(f.fd, f.buffer[:], unix.MSG_TRUNC)
	switch err {
	case unix.EAGAIN, unix.EINTR:
		return idle
	case unix.ENOBUFS:
		return streamLoss
	case nil:
		addr, ok := from.(*unix.SockaddrNetlink)
		if !ok || n <= 0 || n > len(f.buffer) {
			return streamLoss
		}
		signal := processNotification(f.buffer[:n], addr.Pid, f.port)
		switch signal {
		case execSeen:
			f.pid = startedProcess(f.buffer[:n])
		case attachSeen:
			f.target, f.tracer = attachedProcesses(f.buffer[:n])
		}
		return signal
	default:
		return streamClosed
	}
}
