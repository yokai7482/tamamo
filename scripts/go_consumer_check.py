"""Check that another Go module can use tamamo (github.com/yokai7482/tamamo and its engine,
github.com/yokai7482/tamamo/native).

The check plays the part of a module that imports tamamo, without publishing anything:

1. It commits a snapshot of the repository (HEAD, or with --worktree the working tree
   with its uncommitted and untracked files) into a temporary bare repository, and a
   temporary git config points https://github.com/yokai7482/tamamo at it (insteadOf).
2. It creates a module that imports github.com/yokai7482/tamamo/native, holds the Go
   example examples/go/basic (which imports github.com/yokai7482/tamamo) as a second
   package, and requires the snapshot (a pseudo-version), with GOPRIVATE for tamamo and
   an empty module cache.
3. It builds both packages with CGO_ENABLED=0 for linux/amd64, linux/arm64, darwin/arm64,
   and windows/amd64, runs the first on this machine (one request through a chrome profile
   to a local TLS server), and checks that neither `go list -deps` nor the module
   graph contains the upstream modules of the copies in native/third_party
   (github.com/bogdanfinn/..., github.com/quic-go/qpack): a `replace` line of
   tamamo's go.mod would not apply in the other module.

    python scripts/go_consumer_check.py              # the commit HEAD
    python scripts/go_consumer_check.py --worktree   # the working tree
    python scripts/go_consumer_check.py --offline    # modules only from the local module cache

--offline takes the other modules from the module cache of this machine (GOPROXY=file://)
instead of the network, and checks no checksums against sum.golang.org.
"""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE = "github.com/yokai7482/tamamo"
TARGETS = ["linux/amd64", "linux/arm64", "darwin/arm64", "windows/amd64"]
FORBIDDEN = ("github.com/bogdanfinn/", "github.com/quic-go/qpack")

MAIN_GO = """package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/yokai7482/tamamo/native"
)

func main() {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s", r.Proto, r.Header.Get("X-Check"))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	payload, _ := json.Marshal(map[string]any{
		"requestMethod": "GET", "requestUrl": srv.URL + "/", "tlsClientIdentifier": "chrome_160",
		"sessionId": "consumer-check", "headers": map[string]string{"X-Check": "tamamo"},
		"headerOrder": []string{"x-check"}, "insecureSkipVerify": true,
		"timeoutMilliseconds": 10000, "isByteResponse": true})
	out := native.Call(payload)
	native.CloseSession("consumer-check")
	body, _ := base64.StdEncoding.DecodeString(fmt.Sprint(out["body"]))
	if out["status"] != 200 || string(body) != "HTTP/2.0 tamamo" {
		fmt.Fprintf(os.Stderr, "unexpected result: %v %q\\n", out, body)
		os.Exit(1)
	}
	fmt.Printf("%v %s\\n", out["status"], body)
}
"""


def run(cmd, cwd, env=None, capture=False):
    print("+", " ".join(cmd), flush=True)
    res = subprocess.run(cmd, cwd=cwd, env=env, text=True, encoding="utf-8",
                         stdout=subprocess.PIPE if capture else None)
    if res.returncode != 0:
        sys.exit(f"failed ({res.returncode}): {' '.join(cmd)}")
    return res.stdout if capture else ""


def git(*args, env=None):
    return run(["git", *args], ROOT, env=env, capture=True).strip()


def snapshot(worktree):
    """A commit without parents whose tree is HEAD's or the working tree's."""
    if worktree:
        with tempfile.TemporaryDirectory() as tmp:
            index = Path(tmp) / "index"
            shutil.copyfile(git("rev-parse", "--path-format=absolute", "--git-path", "index"), index)
            env = {**os.environ, "GIT_INDEX_FILE": str(index)}
            git("add", "-A", env=env)
            tree = git("write-tree", env=env)
    else:
        tree = git("rev-parse", "HEAD^{tree}")
    # no parents: a shallow clone (CI) can push it
    # a fixed identity: a CI checkout has no user.name / user.email
    ident = {"GIT_AUTHOR_NAME": "go_consumer_check", "GIT_AUTHOR_EMAIL": "go_consumer_check@localhost",
             "GIT_COMMITTER_NAME": "go_consumer_check", "GIT_COMMITTER_EMAIL": "go_consumer_check@localhost"}
    return git("commit-tree", tree, "-m", "go_consumer_check snapshot", env={**os.environ, **ident})


def go_directive():
    for line in (ROOT / "go.mod").read_text(encoding="utf-8").splitlines():
        if line.startswith("go "):
            return line.split()[1]
    sys.exit("go.mod has no go directive")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--worktree", action="store_true", help="check the working tree instead of HEAD")
    ap.add_argument("--offline", action="store_true", help="take the other modules from the local module cache")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory")
    args = ap.parse_args()

    commit = snapshot(args.worktree)
    work = Path(tempfile.mkdtemp(prefix="tamamo-consumer-"))
    env = dict(os.environ)
    try:
        bare, consumer, modcache = work / "tamamo.git", work / "consumer", work / "modcache"
        run(["git", "init", "-q", "--bare", str(bare)], work)
        run(["git", "push", "-q", str(bare), f"{commit}:refs/heads/main"], ROOT)
        gitconfig = work / "gitconfig"
        gitconfig.write_text(f'[url "{bare.as_uri()}"]\n\tinsteadOf = https://{MODULE}\n'
                             "[protocol \"file\"]\n\tallow = always\n", encoding="utf-8")
        local_cache = run(["go", "env", "GOMODCACHE"], ROOT, capture=True).strip()
        env.update(GIT_CONFIG_GLOBAL=str(gitconfig), GIT_CONFIG_NOSYSTEM="1", GOPRIVATE=MODULE,
                   GOMODCACHE=str(modcache), GOFLAGS="-mod=mod", GOWORK="off", CGO_ENABLED="0")
        if args.offline:
            env.update(GOPROXY=(Path(local_cache) / "cache" / "download").as_uri(), GOSUMDB="off")

        consumer.mkdir()
        (consumer / "go.mod").write_text(f"module example.com/tamamo-consumer\n\ngo {go_directive()}\n",
                                         encoding="utf-8")
        (consumer / "main.go").write_text(MAIN_GO, encoding="utf-8")
        (consumer / "basic").mkdir()
        shutil.copyfile(ROOT / "examples" / "go" / "basic" / "main.go", consumer / "basic" / "main.go")
        run(["go", "get", f"{MODULE}/native@{commit}", f"{MODULE}@{commit}"], consumer, env)
        run(["go", "mod", "tidy"], consumer, env)
        version = json.loads(run(["go", "list", "-m", "-json", MODULE], consumer, env, capture=True))["Version"]
        print(f"{MODULE} {version}")

        bad = []
        for target in TARGETS:
            goos, goarch = target.split("/")
            tenv = {**env, "GOOS": goos, "GOARCH": goarch}
            exe = work / f"consumer-{goos}-{goarch}{'.exe' if goos == 'windows' else ''}"
            run(["go", "build", "-o", str(exe), "."], consumer, tenv)
            run(["go", "build", "-o", str(work / f"basic-{goos}-{goarch}{'.exe' if goos == 'windows' else ''}"),
                 "./basic"], consumer, tenv)
            deps = run(["go", "list", "-deps", ".", "./basic"], consumer, tenv, capture=True).split()
            bad += [f"{target}: {d}" for d in deps if d.startswith(FORBIDDEN)]
        mods = run(["go", "list", "-m", "all"], consumer, env, capture=True).splitlines()
        bad += [f"module graph: {m}" for m in mods if m.startswith(FORBIDDEN)]
        if bad:
            sys.exit("the consumer depends on upstream modules of the copies:\n  " + "\n  ".join(bad))
        print(f"no {', '.join(FORBIDDEN)} in `go list -deps` ({', '.join(TARGETS)}) or `go list -m all`")

        host = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(
            platform.machine().lower())
        goos = {"win32": "windows", "darwin": "darwin"}.get(sys.platform, "linux")
        exe = work / f"consumer-{goos}-{host}{'.exe' if goos == 'windows' else ''}"
        if exe.exists():
            run([str(exe)], consumer)
        else:
            print(f"no build for this machine ({goos}/{platform.machine()}): the request is not run")
        print("go consumer check: OK")
    finally:
        if args.keep:
            print(f"kept {work}")
        else:
            # the module cache is read-only
            subprocess.run(["go", "clean", "-modcache"], cwd=work, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
