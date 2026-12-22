package plugins

import "syscall"

// probeExec: a writable page made executable, as the compiler does.
func probeExec() error {
	b, err := syscall.Mmap(-1, 0, syscall.Getpagesize(), syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return err
	}
	defer syscall.Munmap(b)
	return syscall.Mprotect(b, syscall.PROT_READ|syscall.PROT_EXEC)
}
