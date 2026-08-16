package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"screct-manage/internal/cli"
)

func main() {
	app := cli.NewApp()

	if err := app.Init(); err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing: %v\n", err)
		os.Exit(1)
	}

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-c
		fmt.Println("\nExiting...")
		os.Exit(0)
	}()

	if err := app.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
