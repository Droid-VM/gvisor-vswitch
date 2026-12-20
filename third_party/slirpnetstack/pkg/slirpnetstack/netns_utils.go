package slirpnetstack

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

func joinNetNS(nsPath string, run func()) error {
	ch := make(chan error, 2)
	go func() {
		runtime.LockOSThread()
		fd, err := unix.Open(nsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- fmt.Errorf("opening net namespace %q: %v", nsPath, err)
			return
		}
		err = unix.Setns(fd, unix.CLONE_NEWNET)
		_ = unix.Close(fd)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- fmt.Errorf("joining net namespace %q: %v", nsPath, err)
			return
		}
		run()
		ch <- nil
	}()
	// Avoid restoring netns; let the Go runtime reap the locked OS thread.
	return <-ch
}
