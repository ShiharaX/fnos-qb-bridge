package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/urfave/cli/v2"
)

func proxyCmd(ctx *cli.Context) error {
	debug := ctx.Bool("debug")
	bind := ctx.String("bind")
	port := ctx.Int("port")
	user := ctx.String("user")
	pass := ctx.String("pass")
	// The gate is always on: empty values fall back to the documented default
	// instead of turning the login off.
	if user == "" {
		user = "admin"
	}
	if pass == "" {
		pass = "admin"
	}
	proxy := NewFnosProxy(debug, port, user, pass)
	addr := fmt.Sprintf("%s:%d", bind, port)
	fmt.Printf("proxy running on %s\n", addr)
	err := http.ListenAndServe(addr, proxy)
	if err != nil {
		return fmt.Errorf("listen and serve: %w", err)
	}
	return nil
}

func main() {
	app := &cli.App{
		Name:   "fnos-qb-bridge",
		Usage:  "fnos-qb-bridge proxies the fnOS download center qBittorrent WebUI over its unix socket",
		Action: proxyCmd,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:  "bind",
				Usage: "address to listen on, defaults to loopback",
				Value: "127.0.0.1",
			},
			&cli.BoolFlag{
				Name:    "debug",
				Aliases: []string{"d"},
				Value:   false,
			},
			&cli.StringFlag{
				Name:    "user",
				Usage:   "WebUI login user, defaults to $BRIDGE_USER",
				Value:   "admin",
				EnvVars: []string{"BRIDGE_USER"},
			},
			&cli.StringFlag{
				Name:    "pass",
				Usage:   "WebUI login password, defaults to $BRIDGE_PASS, empty disables the login gate",
				Value:   "admin",
				EnvVars: []string{"BRIDGE_PASS"},
			},
			&cli.IntFlag{
				Name:  "port",
				Usage: "proxy running port",
				Value: 8080,
			},
		},
	}

	err := app.Run(os.Args)
	if err != nil {
		log.Fatal(err)
	}
}
