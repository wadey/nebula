package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cmd/internal/ctl"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handoff"
	"github.com/slackhq/nebula/localapi"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/util"
)

// A version string that can be set with
//
//	-ldflags "-X main.Build=SOMEVERSION"
//
// at compile-time.
var Build string

func init() {
	if Build == "" {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			return
		}

		Build = strings.TrimPrefix(info.Main.Version, "v")
	}
}

func main() {
	// commands are either `nebula ctl ...` or `nebula -<flag> ...`
	if code, done := ctl.Subcommand(os.Args); done {
		os.Exit(code)
	}

	configPath := flag.String("config", "", "Path to either a file or directory to load configuration from")
	configTest := flag.Bool("test", false, "Test the config and print the end result. Non zero exit indicates a faulty config")
	printVersion := flag.Bool("version", false, "Print version")
	printUsage := flag.Bool("help", false, "Print command line usage")

	flag.Parse()

	// A word after the daemon's flags is `ctl` in the other place an operator puts it,
	// or a mistyped subcommand, and either way not a daemon to start; see Trailing.
	if code, done := ctl.Trailing(flag.Args(), *configPath); done {
		os.Exit(code)
	}

	if *printVersion {
		fmt.Printf("Version: %s\n", Build)
		os.Exit(0)
	}

	if *printUsage {
		flag.Usage()
		os.Exit(0)
	}

	if *configPath == "" {
		p, err := config.DefaultPath()
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		*configPath = p
	}

	l := logging.NewLogger(os.Stdout)

	c := config.NewC(l)
	err := c.Load(*configPath)
	if err != nil {
		fmt.Printf("failed to load config: %s", err)
		os.Exit(1)
	}

	if err := logging.ApplyConfig(l, c); err != nil {
		fmt.Printf("failed to apply logging config: %s", err)
		os.Exit(1)
	}
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		if err := logging.ApplyConfig(l, c); err != nil {
			l.Error("Failed to reconfigure logger on reload", "error", err)
			r.Failed()
		}
	})

	// A running nebula that is handing itself off started us, join it before building anything
	var hc *handoff.Child
	var opts []nebula.MainOption
	if !*configTest {
		hc, err = handoff.OpenChild(Build, c.GetDuration("handoff.timeout", 30*time.Second))
		if err != nil {
			l.Error("Failed to join the handoff parent", "error", err)
			os.Exit(1)
		}
		if hc != nil {
			l.Info("Started by a live handoff")
			opts = append(opts, nebula.WithHandoffChild(hc))
		}
	}

	ctrl, err := nebula.Main(c, *configTest, Build, l, nil, opts...)
	if err != nil {
		if hc != nil {
			hc.Abort(err.Error())
		}
		util.LogWithContextIfNeeded("Failed to start", err, l)
		os.Exit(1)
	}

	if !*configTest {
		if hc != nil {
			err = ctrl.StartFromHandoff(hc)
		} else {
			err = ctrl.Start()
		}
		if err != nil {
			util.LogWithContextIfNeeded("Error while running", err, l)
			os.Exit(1)
		}

		local := localapi.Wire(ctrl.Context(), l, c, ctrl.Commands(), ctrl.InfoHandler())

		go ctrl.ShutdownBlock()
		notifyReady(l)

		err := ctrl.Wait()

		// os.Exit skips deferred calls, so the sockets are removed here, before either
		// exit below, rather than left to a deferred Stop that would never run.
		local.Stop()

		if res, ok := ctrl.HandedOff(); ok {
			// The replacement owns every tunnel, the tun device and the udp sockets now
			notifyMainPID(l, res.ChildPid)
			res.Release()
			if !res.ChildAlive() {
				// Nothing holds the tunnels anymore. Fail so a supervisor restarts nebula from scratch, systemd
				// refused a MAINPID that was already gone so we are still the process it is watching.
				l.Error("The handoff replacement exited before we did, nebula is down", "pid", res.ChildPid)
				os.Exit(1)
			}
			l.Info("Handed off to the new process, goodbye", "pid", res.ChildPid)
			os.Exit(0)
		}

		if err != nil {
			l.Error("Nebula stopped due to fatal error", "error", err)
			os.Exit(2)
		}

		l.Info("Goodbye")
	}

	os.Exit(0)
}
