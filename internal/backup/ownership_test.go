package backup

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func stubRestoreLookups(t *testing.T) {
	t.Helper()
	oldUser, oldUserID := restoreLookupUser, restoreLookupUserID
	oldGroup, oldGroupID := restoreLookupGroup, restoreLookupGroupID
	t.Cleanup(func() {
		restoreLookupUser, restoreLookupUserID = oldUser, oldUserID
		restoreLookupGroup, restoreLookupGroupID = oldGroup, oldGroupID
	})
	users := map[string]*user.User{
		"nobody": {Uid: "65534", Gid: "65534"},
		"xray":   {Uid: "999", Gid: "999"},
		"custom": {Uid: "1001", Gid: "1001"},
	}
	groups := map[string]*user.Group{
		"nogroup":       {Gid: "65534"},
		"xray":          {Gid: "999"},
		"idleleo-nginx": {Gid: "998"},
		"custom":        {Gid: "1001"},
	}
	restoreLookupUser = func(name string) (*user.User, error) {
		if u, ok := users[name]; ok {
			clone := *u
			return &clone, nil
		}
		return nil, errors.New("unknown user")
	}
	restoreLookupUserID = func(id string) (*user.User, error) {
		for _, u := range users {
			if u.Uid == id {
				clone := *u
				return &clone, nil
			}
		}
		return nil, errors.New("unknown uid")
	}
	restoreLookupGroup = func(name string) (*user.Group, error) {
		if g, ok := groups[name]; ok {
			clone := *g
			return &clone, nil
		}
		return nil, errors.New("unknown group")
	}
	restoreLookupGroupID = func(id string) (*user.Group, error) {
		for _, g := range groups {
			if g.Gid == id {
				clone := *g
				return &clone, nil
			}
		}
		return nil, errors.New("unknown gid")
	}
}

func writeRestoredUnit(t *testing.T, base, body string) {
	t.Helper()
	path := filepath.Join(base, filepath.FromSlash(xrayUnitRel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestResolveRestoreXrayConfigOwner(t *testing.T) {
	stubRestoreLookups(t)

	t.Run("bash nobody service owns 0600 config", func(t *testing.T) {
		root, stage := t.TempDir(), t.TempDir()
		writeRestoredUnit(t, stage, "[Service]\nUser=nobody\n")
		manifest := Manifest{Entries: []Entry{{Path: xrayConfigRel, Mode: 0o600}}}
		got := resolveRestoreXrayConfigOwner(root, stage, manifest)
		want := restoreFileOwner{uid: 65534, gid: 65534, set: true}
		if got != want {
			t.Fatalf("owner=%+v, want %+v", got, want)
		}
	})

	t.Run("bash drop-in overrides user and group", func(t *testing.T) {
		root, stage := t.TempDir(), t.TempDir()
		writeRestoredUnit(t, stage, "[Service]\nUser=root\n")
		dir := filepath.Join(stage, filepath.FromSlash(xrayUnitDropinRel))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "10-user.conf"), []byte("[Service]\nUser=nobody\nGroup=nogroup\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		manifest := Manifest{Entries: []Entry{{Path: xrayConfigRel, Mode: 0o600}}}
		got := resolveRestoreXrayConfigOwner(root, stage, manifest)
		if !got.set || got.uid != 65534 || got.gid != 65534 {
			t.Fatalf("owner=%+v, want nobody:nogroup", got)
		}
	})

	t.Run("go xray user keeps root:xray 0640 policy", func(t *testing.T) {
		root, stage := t.TempDir(), t.TempDir()
		writeRestoredUnit(t, stage, "[Service]\nUser=xray\nGroup=xray\n")
		manifest := Manifest{Entries: []Entry{{Path: xrayConfigRel, Mode: 0o640}}}
		got := resolveRestoreXrayConfigOwner(root, stage, manifest)
		if got.set {
			t.Fatalf("owner override=%+v, want fallback group chown root:xray 0640", got)
		}
	})

	t.Run("root service needs no ownership change", func(t *testing.T) {
		root, stage := t.TempDir(), t.TempDir()
		writeRestoredUnit(t, stage, "[Service]\nUser=root\n")
		manifest := Manifest{Entries: []Entry{{Path: xrayConfigRel, Mode: 0o600}}}
		if got := resolveRestoreXrayConfigOwner(root, stage, manifest); got.set {
			t.Fatalf("owner override=%+v for root service", got)
		}
	})

	t.Run("missing unit uses live unit fallback", func(t *testing.T) {
		root, stage := t.TempDir(), t.TempDir()
		writeRestoredUnit(t, root, "[Service]\nUser=nobody\n")
		manifest := Manifest{Entries: []Entry{{Path: xrayConfigRel, Mode: 0o600}}}
		got := resolveRestoreXrayConfigOwner(root, stage, manifest)
		if !got.set || got.uid != 65534 || got.gid != 65534 {
			t.Fatalf("owner=%+v, want nobody:nogroup", got)
		}
	})

	t.Run("config absent from archive needs no decision", func(t *testing.T) {
		root, stage := t.TempDir(), t.TempDir()
		writeRestoredUnit(t, stage, "[Service]\nUser=nobody\n")
		if got := resolveRestoreXrayConfigOwner(root, stage, Manifest{}); got.set {
			t.Fatalf("owner override=%+v without config entry", got)
		}
	})
}

func TestRestoreChownsXrayConfigToUnitUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to chown the restored config")
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("host has no nobody account: %v", err)
	}
	src := t.TempDir()
	writeFixture(t, src, xrayConfigRel, `{"inbounds":[]}`, 0o600)
	writeFixture(t, src, xrayUnitRel, "[Service]\nUser=nobody\n", 0o644)
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if _, err := Create(context.Background(), src, archive, CreateOptions{Now: time.Unix(1700000000, 0).UTC()}); err != nil {
		t.Fatalf("create: %v", err)
	}
	dst := t.TempDir()
	if _, err := Restore(context.Background(), dst, archive, RestoreOptions{NoPreBackup: true}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	st, err := os.Stat(filepath.Join(dst, filepath.FromSlash(xrayConfigRel)))
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Mode().Perm(); got != 0o600 {
		t.Fatalf("restored xray config mode=%04o, want 0600", got)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("stat lacks ownership details")
	}
	wantUID, _ := strconv.Atoi(nobody.Uid)
	wantGID, _ := strconv.Atoi(nobody.Gid)
	if int(sys.Uid) != wantUID || int(sys.Gid) != wantGID {
		t.Fatalf("restored xray config owner=%d:%d, want %d:%d", sys.Uid, sys.Gid, wantUID, wantGID)
	}
}
