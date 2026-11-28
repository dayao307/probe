package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dayao307/probe/ctl/xdrup"
)

func main() {
	var (
		watchDir       = flag.String("dir", "/data/xdr", "local xDR directory to watch")
		proto          = flag.String("proto", "sftp", "upload protocol: sftp or ftp")
		addr           = flag.String("addr", "127.0.0.1:22", "remote server address host:port")
		user           = flag.String("user", "", "remote login username")
		password       = flag.String("password", "", "remote login password")
		keyPath        = flag.String("key", "", "SSH private key path (sftp)")
		remoteDir      = flag.String("remote-dir", "/upload", "remote target directory")
		scanInterval   = flag.Duration("scan-interval", 2*time.Second, "directory scan interval")
		initialBackoff = flag.Duration("initial-backoff", time.Second, "initial retry backoff")
		maxBackoff     = flag.Duration("max-backoff", 60*time.Second, "maximum retry backoff")
		maxRetries     = flag.Int("max-retries", 0, "max retries per file (0 = unlimited)")
		retention      = flag.String("retention", string(xdrup.RetentionDelete), "local retention: delete, keep, ttl")
		retentionTTL   = flag.Duration("retention-ttl", 24*time.Hour, "local retention TTL when retention=ttl")
		redisAddr      = flag.String("redis-addr", "", "Redis address host:port for status reporting")
		redisPass      = flag.String("redis-password", "", "Redis password")
		redisDB        = flag.Int("redis-db", 0, "Redis database index")
		redisPrefix    = flag.String("redis-prefix", "probe:xdrup", "Redis key prefix")
		once           = flag.Bool("once", false, "run one scan cycle and exit")
	)
	flag.Parse()

	var uploader xdrup.Uploader
	switch *proto {
	case "sftp":
		uploader = xdrup.NewSFTPUploader(xdrup.SFTPConfig{
			Addr:           *addr,
			User:           *user,
			Password:       *password,
			PrivateKeyPath: *keyPath,
			RemoteDir:      *remoteDir,
		})
	case "ftp":
		uploader = xdrup.NewFTPUploader(xdrup.FTPConfig{
			Addr:      *addr,
			User:      *user,
			Password:  *password,
			RemoteDir: *remoteDir,
		})
	default:
		fmt.Fprintf(os.Stderr, "unsupported protocol: %s\n", *proto)
		os.Exit(2)
	}
	defer func() { _ = uploader.Close() }()

	var store xdrup.StatusStore
	if *redisAddr != "" {
		store = xdrup.NewRedisStatusStore(*redisAddr, *redisPass, *redisDB, *redisPrefix)
		defer func() { _ = store.Close() }()
	}

	svc, err := xdrup.NewService(xdrup.Config{
		WatchDir:       *watchDir,
		ScanInterval:   *scanInterval,
		InitialBackoff: *initialBackoff,
		MaxBackoff:     *maxBackoff,
		MaxRetries:     *maxRetries,
		Retention:      xdrup.RetentionPolicy(*retention),
		RetentionTTL:   *retentionTTL,
	}, uploader, store)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init service failed: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *once {
		if err := svc.RunOnce(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "upload cycle failed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := svc.Run(ctx); err != nil && err != context.Canceled {
		fmt.Fprintf(os.Stderr, "service exited with error: %v\n", err)
		os.Exit(1)
	}
}
