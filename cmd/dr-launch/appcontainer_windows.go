// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// containerName names the app's AppContainer profile. It is created on first use and kept, so
// the app's settings folder stays the same between runs.
const containerName = "IoFinnet.DRRecovery"

var (
	userenv                         = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile   = userenv.NewProc("CreateAppContainerProfile")
	procDeriveAppContainerSidFromAC = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	procGetAppContainerFolderPath   = userenv.NewProc("GetAppContainerFolderPath")
)

// procThreadAttributeSecurityCapabilities is PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES.
const procThreadAttributeSecurityCapabilities = 0x00020009

// securityCapabilities is SECURITY_CAPABILITIES: the AppContainer and its capabilities, none here.
type securityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

// hresultAlreadyExists is HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS).
const hresultAlreadyExists = 0x800700B7

// containerSID creates the app's AppContainer profile, or finds it when it exists already.
func containerSID() (*windows.SID, error) {
	name, _ := windows.UTF16PtrFromString(containerName)
	display, _ := windows.UTF16PtrFromString("DR Recovery")
	var sid *windows.SID
	hr, _, _ := procCreateAppContainerProfile.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(display)),
		uintptr(unsafe.Pointer(display)), 0, 0, uintptr(unsafe.Pointer(&sid)))
	if hr == hresultAlreadyExists {
		hr, _, _ = procDeriveAppContainerSidFromAC.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid)))
	}
	if hr != 0 {
		return nil, fmt.Errorf("cannot create the AppContainer: HRESULT 0x%08x", uint32(hr))
	}
	return sid, nil
}

// containerFolder is the AppContainer's own folder, the one place it can write by default.
func containerFolder(sid *windows.SID) (string, error) {
	sidText, _ := windows.UTF16PtrFromString(sid.String())
	var path *uint16
	hr, _, _ := procGetAppContainerFolderPath.Call(uintptr(unsafe.Pointer(sidText)), uintptr(unsafe.Pointer(&path)))
	if hr != 0 {
		return "", fmt.Errorf("cannot find the AppContainer's folder: HRESULT 0x%08x", uint32(hr))
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(path))
	return windows.UTF16PtrToString(path), nil
}

// grant adds an access entry for sid to the folder's access list, inherited by what is in the
// folder, keeping the entries already there.
func grant(folder string, sid *windows.SID, mask windows.ACCESS_MASK) error {
	return grantEntry(folder, sid, mask, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

func grantEntry(folder string, sid *windows.SID, mask windows.ACCESS_MASK, inheritance uint32) error {
	sd, err := windows.GetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, dacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(folder, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// userFolders are where backups usually are and exports go: the AppContainer may read and write
// them (docs/security/network-isolation.md). It sees nothing else of the user's files.
var userFolders = []string{"Documents", "Desktop", "Downloads"}

// runInAppContainer starts program in the AppContainer and waits for it.
func runInAppContainer(program string, args []string) (uint32, error) {
	sid, err := containerSID()
	if err != nil {
		return 0, err
	}
	defer windows.FreeSid(sid)
	folder, err := containerFolder(sid)
	if err != nil {
		return 0, err
	}

	// The program's own files: read and run. An installed app in Program Files can be read by every
	// AppContainer already (ALL APPLICATION PACKAGES), and a user cannot change that folder's access
	// list, so a refusal there is not an error: if the files cannot be read, the app fails to start.
	read := windows.ACCESS_MASK(windows.GENERIC_READ | windows.GENERIC_EXECUTE)
	dirs := appDirs(program, args)
	for _, dir := range dirs {
		if err := grant(dir, sid, read); err != nil && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return 0, fmt.Errorf("cannot let the AppContainer read %s: %w", dir, err)
		}
	}
	if err := grantUserFolders(folder, sid); err != nil {
		return 0, err
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, name := range userFolders {
			dirs = append(dirs, filepath.Join(home, name))
		}
	}
	grantAncestorAttributes(dirs, sid)

	env, err := containerEnv(folder)
	if err != nil {
		return 0, err
	}
	return startAndWait(program, args, sid, env)
}

// grantsDone marks, in the AppContainer's folder, that the user folders were granted. Granting
// rewrites the access list of every file below them, so it is done once, not at every start.
const grantsDone = "user-folders-granted-v1"

// grantUserFolders lets the AppContainer read and write the user folders, once.
func grantUserFolders(folder string, sid *windows.SID) error {
	marker := filepath.Join(folder, grantsDone)
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	rw := windows.ACCESS_MASK(windows.GENERIC_READ | windows.GENERIC_WRITE | windows.GENERIC_EXECUTE | windows.DELETE)
	for _, name := range userFolders {
		dir := filepath.Join(home, name)
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		if err := grant(dir, sid, rw); err != nil {
			return fmt.Errorf("cannot let the AppContainer use %s: %w", dir, err)
		}
	}
	return os.WriteFile(marker, nil, 0o600)
}

// grantAncestorAttributes lets the AppContainer read the attributes, and only those, of the
// folders above dirs, up to the drive's root: Node resolves a path one folder at a time from the
// root, and stops at the first it may not look at. Best effort, as for the app's folders: where the
// user may not change the access list, the folder stays as it is.
func grantAncestorAttributes(dirs []string, sid *windows.SID) {
	attrs := windows.ACCESS_MASK(windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	done := map[string]bool{}
	for _, dir := range dirs {
		for _, a := range ancestors(dir) {
			if key := strings.ToLower(a); !done[key] {
				done[key] = true
				_ = grantEntry(a, sid, attrs, windows.NO_INHERITANCE)
			}
		}
	}
}

// ancestors are the folders above dir, its drive's root last.
func ancestors(dir string) []string {
	var out []string
	for d := filepath.Dir(filepath.Clean(dir)); ; d = filepath.Dir(d) {
		out = append(out, d)
		if filepath.Dir(d) == d {
			return out
		}
	}
}

// appDirs are the folders the program's files are in: the program's own, and the app Electron is
// given as its first argument that is not a flag: that folder, or a script's folder.
func appDirs(program string, args []string) []string {
	dirs := []string{filepath.Dir(program)}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if abs, err := filepath.Abs(arg); err == nil {
			if info, err := os.Stat(abs); err == nil {
				if !info.IsDir() {
					abs = filepath.Dir(abs)
				}
				dirs = append(dirs, abs)
			}
		}
		break
	}
	return dirs
}

// containerEnv is this process's environment with the temporary and roaming data folders moved
// into the AppContainer's own folder, where it can write. LOCALAPPDATA stays: Windows derives an
// AppContainer's own paths from it.
func containerEnv(folder string) ([]string, error) {
	set := map[string]string{
		"TEMP":    filepath.Join(folder, "Temp"),
		"TMP":     filepath.Join(folder, "Temp"),
		"APPDATA": filepath.Join(folder, "Roaming"),
	}
	for _, dir := range set {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	var env []string
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, replaced := set[strings.ToUpper(k)]; replaced {
				continue
			}
		}
		env = append(env, kv)
	}
	for k, v := range set {
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	return env, nil
}

// startAndWait creates the process in the AppContainer, inside a job that ends it if the
// launcher ends, passes it the standard handles, and returns its exit code.
func startAndWait(program string, args []string, sid *windows.SID, env []string) (uint32, error) {
	caps := securityCapabilities{AppContainerSid: sid}
	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return 0, err
	}
	defer attrs.Delete()
	if err := attrs.Update(procThreadAttributeSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
		return 0, fmt.Errorf("security capabilities: %w", err)
	}

	si := new(windows.StartupInfoEx)
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.ProcThreadAttributeList = attrs.List()
	pipes, err := newStdPipes()
	if err != nil {
		return 0, err
	}
	defer pipes.closeChildEnds()
	handles := []windows.Handle{pipes.in, pipes.out, pipes.err}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return 0, fmt.Errorf("handle list: %w", err)
	}
	si.Flags |= windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = pipes.in, pipes.out, pipes.err
	inherit := true

	cmdLine, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{program}, args...)))
	appName, _ := windows.UTF16PtrFromString(program)
	envBlock := utf16Env(env)
	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	if err := windows.CreateProcess(appName, cmdLine, nil, nil, inherit, flags, &envBlock[0], nil, &si.StartupInfo, &pi); err != nil {
		return 0, fmt.Errorf("cannot start %s in the AppContainer: %w", program, err)
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	job, err := killOnCloseJob()
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, exitNotIsolated)
		return 0, err
	}
	defer windows.CloseHandle(job)
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, exitNotIsolated)
		return 0, fmt.Errorf("job: %w", err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, exitNotIsolated)
		return 0, err
	}
	// The child has its copies now; with ours closed, its output ends when it does.
	pipes.closeChildEnds()
	copied := pipes.forward()
	if _, err := windows.WaitForSingleObject(pi.Process, windows.INFINITE); err != nil {
		return 0, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		return 0, err
	}
	// The last of the output; processes the app started may hold the pipes a little longer.
	select {
	case <-copied:
	case <-time.After(2 * time.Second):
	}
	return code, nil
}

// stdPipes are the child's standard handles: pipes, never the console or a file of the
// launcher's. Node in Electron opens the NUL device for a standard handle it is not given, and an
// AppContainer cannot open NUL, so a missing handle (an app started from a shortcut has none)
// would end it at once. stdin gives end of input at once; stdout and stderr are copied to the
// launcher's own.
type stdPipes struct {
	in, out, err     windows.Handle // the child's ends, inheritable
	outRead, errRead windows.Handle // the launcher's ends
	closed           bool
}

func newStdPipes() (*stdPipes, error) {
	sa := &windows.SecurityAttributes{InheritHandle: 1}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p := &stdPipes{}
	var inWrite windows.Handle
	if err := windows.CreatePipe(&p.in, &inWrite, sa, 0); err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	_ = windows.CloseHandle(inWrite) // nothing to read: end of input at once
	if err := windows.CreatePipe(&p.outRead, &p.out, sa, 0); err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	if err := windows.CreatePipe(&p.errRead, &p.err, sa, 0); err != nil {
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}
	// Only the child's ends are inherited.
	_ = windows.SetHandleInformation(p.outRead, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(p.errRead, windows.HANDLE_FLAG_INHERIT, 0)
	return p, nil
}

func (p *stdPipes) closeChildEnds() {
	if p.closed {
		return
	}
	p.closed = true
	_ = windows.CloseHandle(p.in)
	_ = windows.CloseHandle(p.out)
	_ = windows.CloseHandle(p.err)
}

// forward copies the child's stdout and stderr to the launcher's; the channel closes when both
// have ended. It reads to the end even when the launcher's own cannot be written (started from a
// shortcut, it has none): a closed pipe would fail the app's next write.
func (p *stdPipes) forward() <-chan struct{} {
	done := make(chan struct{})
	copyTo := func(from windows.Handle, to *os.File, finished chan<- struct{}) {
		f := os.NewFile(uintptr(from), "child")
		_, _ = io.Copy(&drainingWriter{w: to}, f)
		_ = f.Close()
		finished <- struct{}{}
	}
	finished := make(chan struct{}, 2)
	go copyTo(p.outRead, os.Stdout, finished)
	go copyTo(p.errRead, os.Stderr, finished)
	go func() {
		<-finished
		<-finished
		close(done)
	}()
	return done
}

// drainingWriter writes to w until a write fails, and then discards.
type drainingWriter struct{ w io.Writer }

func (d *drainingWriter) Write(b []byte) (int, error) {
	if d.w != nil {
		if _, err := d.w.Write(b); err != nil {
			d.w = nil
		}
	}
	return len(b), nil
}

// killOnCloseJob is a job that ends its processes when its last handle closes: the app does not
// outlive the launcher, as on Linux.
func killOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// utf16Env is env as a Windows environment block: NUL-separated UTF-16, ending in two NULs.
func utf16Env(env []string) []uint16 {
	var block []uint16
	for _, kv := range env {
		u, err := windows.UTF16FromString(kv)
		if err != nil {
			continue
		}
		block = append(block, u...)
	}
	return append(block, 0)
}
