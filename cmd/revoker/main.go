// Command revoker keeps the deny list that blocks the live AWS sessions of deprovisioned
// IAM Identity Center users (see internal/revoke). The sync Lambda invokes it
// synchronously with the users it deprovisions, and a schedule invokes it to expire old
// entries. Outside Lambda it reads one request as JSON from stdin, for example
// `echo '{}' | go run ./cmd/revoker` to only expire old entries.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/aws/aws-lambda-go/lambda"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/ssoadmin"

	"github.com/kgns/gws-identitycenter-sync/internal/config"
	"github.com/kgns/gws-identitycenter-sync/internal/logging"
	"github.com/kgns/gws-identitycenter-sync/internal/revoke"
)

func main() {
	log := logging.New()

	if os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != "" {
		lambda.Start(func(ctx context.Context, raw json.RawMessage) (revoke.Response, error) {
			return handle(ctx, log, raw)
		})
		return
	}

	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		log.Error("read request from stdin", "err", err)
		os.Exit(1)
	}
	resp, err := handle(context.Background(), log, raw)
	if err != nil {
		log.Error("revoke failed", "err", err)
		os.Exit(1)
	}
	out, _ := json.Marshal(resp)
	fmt.Println(string(out))
}

// handle serves one request. A payload without a "users" list (the scheduled
// EventBridge event, or an empty object) only expires old entries.
func handle(ctx context.Context, log *slog.Logger, raw json.RawMessage) (revoke.Response, error) {
	var req revoke.Request
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return revoke.Response{}, fmt.Errorf("parse request: %w", err)
		}
	}

	cfg, err := config.LoadRevokerFromEnv()
	if err != nil {
		return revoke.Response{}, err
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.Region))
	if err != nil {
		return revoke.Response{}, fmt.Errorf("loading AWS config: %w", err)
	}
	svc, err := revoke.NewService(organizations.NewFromConfig(awsCfg), iam.NewFromConfig(awsCfg), revoke.Config{
		SCPID:            cfg.SCPArn,
		ManagedPolicyARN: cfg.ManagedPolicyARN,
		Hold:             cfg.Hold,
		HoldSource:       revoke.NewSessionHold(ssoadmin.NewFromConfig(awsCfg), cfg.IdentityStoreID),
		DryRun:           cfg.DryRun,
	}, log)
	if err != nil {
		return revoke.Response{}, err
	}

	resp, err := svc.Revoke(ctx, req)
	if err != nil {
		return resp, err
	}
	log.Info("revoke complete", "added", resp.Added, "expired", resp.Expired, "denied", resp.Denied,
		"updated", resp.Updated, "hold_hours", resp.HoldHours, "dryRun", cfg.DryRun)
	return resp, nil
}
