package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/zafrem/bastion-sentinel/cache"
	"github.com/zafrem/bastion-sentinel/config"
	"github.com/zafrem/bastion-sentinel/engine"
	"github.com/zafrem/bastion-sentinel/hooks"
	sentinelv1 "github.com/zafrem/bastion-sentinel/proto"
	"github.com/zafrem/bastion-sentinel/types"
)

type grpcTraceKey struct{}

func grpcTraceInterceptor(ctx context.Context, req interface{}, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	return handler(context.WithValue(ctx, grpcTraceKey{}, headerTrace(ctx)), req)
}

// headerTrace is the trace context the caller sent in gRPC metadata, with new ids where it sent none.
func headerTrace(ctx context.Context) TraceContext {
	md, _ := metadata.FromIncomingContext(ctx)
	first := func(key string) string {
		if v := md.Get(key); len(v) > 0 {
			return v[0]
		}
		return ""
	}
	return extractTraceContext(first("x-trace-id"), first("x-span-id"), first("x-parent-span-id"),
		first("x-tenant-id"), first("x-user-id"), first("x-request-id"))
}

// traceFromGRPCCtx is the trace context of a unary call; a stream has none stored, so it is read from its metadata.
func traceFromGRPCCtx(ctx context.Context) TraceContext {
	if tc, ok := ctx.Value(grpcTraceKey{}).(TraceContext); ok {
		return tc
	}
	return headerTrace(ctx)
}

// about completes a trace context for one checked request: the request itself says who it is about where the
// caller's metadata does not.
func (tc TraceContext) about(meta map[string]string, requestID, profile string) TraceContext {
	if tc.TenantID == "" {
		tc.TenantID = meta["tenant_id"]
	}
	if tc.UserID == "" {
		tc.UserID = meta["user_id"]
	}
	tc.RequestID, tc.Profile = requestID, profile
	return tc
}

// GRPC is the gRPC server for Bastion-Sentinel.
type GRPC struct {
	sentinelv1.UnimplementedSentinelServiceServer

	mu        sync.RWMutex
	val       cache.Validator
	cacheRef  cache.Cache
	cfg       *config.Config
	cfgPath   string
	started   time.Time
	srv       *grpc.Server
	tls       bool
	log       *slog.Logger
	notifier  *Notifier
	outputEng *engine.OutputEngine
	pub       *EventPublisher
	hm        *hooks.Manager
}

// Hooks returns the hook manager so external coordinators can register listeners.
func (g *GRPC) Hooks() *hooks.Manager { return g.hm }

// NoticeTrailerKey is the gRPC trailing-metadata key that carries the JSON
// user notice. The proto schema is unchanged: callers that want the end-user
// explanation read this trailer. It is a "-bin" key, so gRPC base64-encodes it.
const NoticeTrailerKey = "x-bastion-user-notice-bin"

// setNoticeTrailer attaches the end-user notice to a unary response as a
// trailer. Best effort: a context with no transport stream is ignored.
func setNoticeTrailer(ctx context.Context, n *types.UserNotice) {
	if n == nil {
		return
	}
	b, err := json.Marshal(n)
	if err != nil {
		return
	}
	_ = grpc.SetTrailer(ctx, metadata.Pairs(NoticeTrailerKey, string(b)))
}

func NewGRPC(cfg *config.Config, val cache.Validator, c cache.Cache, cfgPath string, log *slog.Logger, notifier *Notifier) *GRPC {
	var pub *EventPublisher
	if cfg.Events.NATSUrl != "" {
		pub = NewEventPublisher(cfg.Events.NATSUrl)
	}
	outEng, _ := engine.NewOutputEngine(cfg) // best-effort; nil means ValidateOutputStream returns Unimplemented
	g := &GRPC{
		cfg:       cfg,
		val:       val,
		cacheRef:  c,
		cfgPath:   cfgPath,
		started:   time.Now(),
		log:       log,
		notifier:  notifier,
		outputEng: outEng,
		pub:       pub,
		hm:        hooks.New(),
	}
	g.srv = g.newServer()
	return g
}

// newServer builds the gRPC server with its interceptors (and any extra options, such as TLS).
func (g *GRPC) newServer(extra ...grpc.ServerOption) *grpc.Server {
	opts := append([]grpc.ServerOption{
		grpc.MaxRecvMsgSize(1 << 20),
		grpc.ChainUnaryInterceptor(g.authUnaryInterceptor, grpcTraceInterceptor),
		grpc.ChainStreamInterceptor(g.authStreamInterceptor),
	}, extra...)
	srv := grpc.NewServer(opts...)
	sentinelv1.RegisterSentinelServiceServer(srv, g)
	return srv
}

// EnableTLS serves gRPC over TLS using the given PEM files. With all three empty it does nothing
// and the server stays plaintext. clientCAFile (optional) requires client certificates (mutual TLS).
// Call it before serving; it returns an error for incomplete or unreadable configuration.
func (g *GRPC) EnableTLS(certFile, keyFile, clientCAFile string) error {
	creds, err := serverTLSCredentials(certFile, keyFile, clientCAFile)
	if err != nil {
		return err
	}
	if creds == nil {
		return nil
	}
	g.srv = g.newServer(grpc.Creds(creds))
	g.tls = true
	return nil
}

// TLSEnabled reports whether EnableTLS turned TLS on.
func (g *GRPC) TLSEnabled() bool { return g.tls }

func (g *GRPC) Addr() string {
	return fmt.Sprintf(":%d", g.cfg.Server.GRPCPort)
}

func (g *GRPC) ListenAndServe() error {
	ln, err := net.Listen("tcp", g.Addr())
	if err != nil {
		return err
	}
	return g.srv.Serve(ln)
}

// Serve accepts connections on lis (used by tests with an in-memory listener).
func (g *GRPC) Serve(lis net.Listener) error { return g.srv.Serve(lis) }

func (g *GRPC) Shutdown() {
	g.srv.GracefulStop()
}

// Reload swaps the engine and config atomically (mirrors REST /v1/config/reload).
func (g *GRPC) Reload(cfg *config.Config, newEng cache.Validator) {
	outEng, err := engine.NewOutputEngine(cfg)
	if err != nil {
		g.log.Error("output engine rebuild failed; output checks are unchanged", "err", err)
	}
	g.mu.Lock()
	g.cfg = cfg
	if err == nil {
		g.outputEng = outEng
	}
	if cv, ok := g.val.(*cache.CachedValidator); ok {
		cv.SwapEngine(newEng)
	} else {
		g.val = newEng
		_ = g.cacheRef.Flush()
	}
	g.mu.Unlock()
}

// ─── RPC: Validate ────────────────────────────────────────────────────────────

func (g *GRPC) Validate(ctx context.Context, req *sentinelv1.ValidateRequest) (*sentinelv1.ValidateResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	g.mu.RLock()
	eng := g.val
	g.mu.RUnlock()

	resp := eng.Validate(toEngineRequest(req))
	setNoticeTrailer(ctx, resp.Notice)
	observeInput(string(resp.Status), resp.Profile, resp.ProcessingTimeMs, resp.PromptCheck.RiskScore)
	g.log.Info("validate",
		"request_id", resp.RequestID,
		"status", resp.Status,
		"processing_time_ms", resp.ProcessingTimeMs,
		"prompt_injection_score", resp.PromptCheck.RiskScore,
		"metadata_valid", resp.MetadataCheck.Status == "PASSED",
		"method", resp.PromptCheck.Method,
	)
	g.notifier.Notify(resp)

	// Emit Foundation events (doc 02).
	tc := traceFromGRPCCtx(ctx).about(req.GetMetadata(), resp.RequestID, resp.Profile)
	recordInput(ctx, g.pub, g.hm, tc, "grpc", resp, newVerdict(resp))

	return toProtoResponse(resp), nil
}

// ─── RPC: ValidateInputStream ────────────────────────────────────────────────
// Bidirectional streaming: client sends ValidateRequests, server responds with
// a ValidateResponse for each one. Useful for low-latency batch pipelines that
// need per-item results without the full batch round-trip.

func (g *GRPC) ValidateInputStream(stream sentinelv1.SentinelService_ValidateInputStreamServer) error {
	g.mu.RLock()
	eng := g.val
	g.mu.RUnlock()

	for {
		req, err := stream.Recv()
		if err != nil {
			return err // io.EOF → normal stream close
		}
		resp := eng.Validate(toEngineRequest(req))
		observeInput(string(resp.Status), resp.Profile, resp.ProcessingTimeMs, resp.PromptCheck.RiskScore)

		g.notifier.Notify(resp)
		tc := headerTrace(stream.Context()).about(req.GetMetadata(), resp.RequestID, resp.Profile)
		recordInput(stream.Context(), g.pub, g.hm, tc, "stream", resp, newVerdict(resp))

		if err := stream.Send(toProtoResponse(resp)); err != nil {
			return err
		}
	}
}

// ─── RPC: ValidateOutputStream ───────────────────────────────────────────────
// Bidirectional streaming for output validation. The client sends output
// payloads encoded as ValidateRequest.query (LLM response text) with metadata
// carrying user and retrieval context. Returns ValidateResponse per item.

func (g *GRPC) ValidateOutputStream(stream sentinelv1.SentinelService_ValidateOutputStreamServer) error {
	g.mu.RLock()
	outEng := g.outputEng
	g.mu.RUnlock()

	if outEng == nil {
		return status.Error(codes.Unavailable, "output engine not initialised")
	}

	for {
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		meta := req.GetMetadata()
		if meta == nil {
			meta = map[string]string{}
		}
		outResp := validateOutput(outEng, types.OutputValidateRequest{
			RequestID:   req.GetRequestId(),
			LLMResponse: req.GetQuery(),
			User: types.UserContext{
				TenantID:    meta["tenant_id"],
				UserID:      meta["user_id"],
				AccessLevel: meta["access_level"],
			},
		})

		tc := headerTrace(stream.Context()).about(meta, req.GetRequestId(), outResp.Profile)
		// The response was checked for the user the message names, whoever is relaying it.
		if meta["tenant_id"] != "" {
			tc.TenantID = meta["tenant_id"]
		}
		if meta["user_id"] != "" {
			tc.UserID = meta["user_id"]
		}
		recordOutput(g.pub, tc, outResp)

		pbStatus := sentinelv1.ValidateResponse_PASSED
		if outResp.Status == types.OutputStatusBlocked {
			pbStatus = sentinelv1.ValidateResponse_BLOCKED
		}
		if err := stream.Send(&sentinelv1.ValidateResponse{
			RequestId:        req.GetRequestId(),
			Status:           pbStatus,
			ProcessingTimeMs: float32(outResp.ProcessingTimeMs),
			ErrorMessage:     outResp.ErrorMessage,
			Profile:          outResp.Profile,
			ExtractedData: &sentinelv1.ExtractedData{
				TenantId:     meta["tenant_id"],
				UserId:       meta["user_id"],
				CleanedQuery: outResp.ValidatedResponse,
			},
		}); err != nil {
			return err
		}
	}
}

// ─── RPC: ValidateBatch ───────────────────────────────────────────────────────

func (g *GRPC) ValidateBatch(ctx context.Context, req *sentinelv1.BatchRequest) (*sentinelv1.BatchResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}

	g.mu.RLock()
	eng := g.val
	g.mu.RUnlock()

	resps := make([]types.ValidateResponse, len(req.Requests))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for i, r := range req.Requests {
		wg.Add(1)
		go func(idx int, r *sentinelv1.ValidateRequest) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if r.RequestId == "" {
				r.RequestId = fmt.Sprintf("batch-%d", idx+1)
			}
			resp := eng.Validate(toEngineRequest(r))
			mu.Lock()
			resps[idx] = resp
			mu.Unlock()
		}(i, r)
	}
	wg.Wait()

	var passed, blocked int32
	results := make([]*sentinelv1.ValidateResponse, len(resps))
	for i, resp := range resps {
		results[i] = toProtoResponse(resp)
		observeInput(string(resp.Status), resp.Profile, resp.ProcessingTimeMs, resp.PromptCheck.RiskScore)
		// Each item gets its own trace unless the caller named one.
		tc := headerTrace(ctx).about(req.Requests[i].GetMetadata(), resp.RequestID, resp.Profile)
		recordInput(ctx, g.pub, g.hm, tc, "batch", resp, newVerdict(resp))
		if resp.Status == types.StatusPassed {
			passed++
		} else {
			blocked++
		}
	}
	g.notifier.NotifyWorst(resps)
	return &sentinelv1.BatchResponse{
		Total:   int32(len(results)), // #nosec G115 -- bounded by the request batch size
		Passed:  passed,
		Blocked: blocked,
		Results: results,
	}, nil
}

// ─── RPC: Health ──────────────────────────────────────────────────────────────

func (g *GRPC) Health(_ context.Context, _ *sentinelv1.HealthRequest) (*sentinelv1.HealthResponse, error) {
	g.mu.RLock()
	version := g.cfg.Version
	g.mu.RUnlock()
	return &sentinelv1.HealthResponse{
		Status:        "ok",
		Version:       version,
		UptimeSeconds: time.Since(g.started).Seconds(),
		Engine:        "ready",
	}, nil
}

// ─── mapping helpers ──────────────────────────────────────────────────────────

func toEngineRequest(req *sentinelv1.ValidateRequest) types.ValidateRequest {
	meta := req.Metadata
	if meta == nil {
		meta = map[string]string{}
	}
	var opts types.ValidateOptions
	if req.Options != nil {
		opts.StrictMode = req.Options.StrictMode
		opts.TimeoutMs = int(req.Options.TimeoutMs)
		opts.IncludeDetails = req.Options.IncludeDetails
	}
	return types.ValidateRequest{
		RequestID: req.RequestId,
		Query:     req.Query,
		Metadata:  meta,
		Options:   opts,
	}
}

func toProtoResponse(resp types.ValidateResponse) *sentinelv1.ValidateResponse {
	pbStatus := sentinelv1.ValidateResponse_UNKNOWN
	switch resp.Status {
	case types.StatusPassed:
		pbStatus = sentinelv1.ValidateResponse_PASSED
	case types.StatusBlocked:
		pbStatus = sentinelv1.ValidateResponse_BLOCKED
	case types.StatusError:
		pbStatus = sentinelv1.ValidateResponse_ERROR
	}

	message := resp.ErrorMessage
	if f, ok := resp.IndustryBlock(); ok {
		// The message has no field for a filter's finding; this says why a request that passed the core checks is blocked.
		message = "INDUSTRY_FILTER_BLOCKED: " + f.Reason
	}

	return &sentinelv1.ValidateResponse{
		RequestId:        resp.RequestID,
		Status:           pbStatus,
		ProcessingTimeMs: float32(resp.ProcessingTimeMs),
		ErrorMessage:     message,
		Profile:          resp.Profile,
		Timestamp:        resp.Timestamp.UTC().Format(time.RFC3339Nano),
		PromptCheck: &sentinelv1.PromptCheck{
			Status:          string(resp.PromptCheck.Status),
			RiskScore:       float32(resp.PromptCheck.RiskScore),
			Method:          resp.PromptCheck.Method,
			MatchedPatterns: nilSafeProto(resp.PromptCheck.MatchedPatterns),
		},
		MetadataCheck: &sentinelv1.MetadataCheck{
			Status:                string(resp.MetadataCheck.Status),
			RequiredFieldsPresent: len(resp.MetadataCheck.MissingFields) == 0,
			MissingFields:         nilSafeProto(resp.MetadataCheck.MissingFields),
			FormatErrors:          nilSafeProto(resp.MetadataCheck.FormatErrors),
		},
		ExtractedData: &sentinelv1.ExtractedData{
			TenantId:     resp.ExtractedData.TenantID,
			UserId:       resp.ExtractedData.UserID,
			CleanedQuery: resp.ExtractedData.CleanedQuery,
		},
	}
}

func nilSafeProto(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
