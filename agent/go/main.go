package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func parseCLIArgs(args []string) (Config, error) {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)

	var cfg Config
	var verboseLong bool
	fs.StringVar(&cfg.Host, "host", "0.0.0.0", "Host address to bind to")
	fs.IntVar(&cfg.Port, "port", 8000, "Port to bind to")
	fs.BoolVar(&cfg.Verbose, "v", false, "Verbose logging")
	fs.BoolVar(&verboseLong, "verbose", false, "Verbose logging")
	fs.StringVar(&cfg.AuthToken, "auth", "", "Optional Bearer token required for non-loopback requests")
	fs.StringVar(&cfg.PythonPath, "python", "", "Optional explicit path to Python >= 3.6 interpreter")
	fs.BoolVar(&cfg.EnableUpdate, "enable-update", false, "Enable /update self-replacement endpoint")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if verboseLong {
		cfg.Verbose = true
	}

	// Support agent.py positional CLI syntax: agent [host] [port]
	pos := fs.Args()
	if len(pos) >= 1 && pos[0] != "" {
		cfg.Host = pos[0]
	}
	if len(pos) >= 2 && pos[1] != "" {
		p, err := strconv.Atoi(pos[1])
		if err != nil {
			return cfg, fmt.Errorf("invalid port %q: %w", pos[1], err)
		}
		cfg.Port = p
	}
	return cfg, nil
}

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "Only one usage of each socket address")
}

func main() {
	cfg, err := parseCLIArgs(os.Args[1:])
	if err != nil {
		os.Exit(2)
	}

	agent := NewAgentServer(cfg)
	defer agent.Close()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	server := &http.Server{
		Addr:              addr,
		Handler:           agent.Handler(),
		ReadHeaderTimeout: 30 * time.Second,
	}
	agent.httpServer = server

	startMsg := fmt.Sprintf("Starting CAPE Agent %s on %s\n", AgentVersion, addr)
	if cfg.Verbose {
		fmt.Print(startMsg)
		if cfg.AuthToken != "" {
			fmt.Println("Authentication enabled.")
		}
	} else {
		_, _ = agent.logOut.Write([]byte(startMsg))
	}

	// Retry port bind briefly to support /update restarts while the old process exits.
	for attempt := 0; attempt < 10; attempt++ {
		ln, listenErr := net.Listen("tcp", addr)
		if listenErr != nil {
			if isAddrInUseError(listenErr) && attempt < 9 {
				agent.logger.Printf("Port %d busy, retrying in 1s...", cfg.Port)
				time.Sleep(1 * time.Second)
				continue
			}
			log.Fatalf("Listen(%s): %v", addr, listenErr)
		}

		serveErr := server.Serve(ln)
		if errors.Is(serveErr, http.ErrServerClosed) {
			return
		}
		if serveErr != nil {
			log.Fatalf("Serve(%s): %v", addr, serveErr)
		}
		return
	}
}
