package api

import (
	"context"
	"encoding/json"

	"github.com/tensorGT/verdict/internal/domain"
	"github.com/tensorGT/verdict/internal/risk"
	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
)

func init() {
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Name() string { return "json" }
func (jsonCodec) Marshal(v any) ([]byte, error) { return json.Marshal(v) }
func (jsonCodec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

// GRPCVerifyRequest is the gRPC request payload for risk.v1.RiskService/VerifyEvent.
type GRPCVerifyRequest struct {
	RequestID      string `json:"request_id"`
	Email          string `json:"email"`
	ExternalUserID string `json:"external_user_id"`
	Action         string `json:"action"`
}

// RiskGRPCService exposes RiskEngine over gRPC (:50051).
type RiskGRPCService interface {
	VerifyEvent(ctx context.Context, req *GRPCVerifyRequest) (*domain.VerifyResponse, error)
}

type riskGRPCImpl struct {
	engine *risk.Engine
}

func (s *riskGRPCImpl) VerifyEvent(ctx context.Context, req *GRPCVerifyRequest) (*domain.VerifyResponse, error) {
	return s.engine.Verify(ctx, req.RequestID, domain.VerifyRequest{
		Email:          req.Email,
		ExternalUserID: req.ExternalUserID,
		Action:         req.Action,
	})
}

// RegisterGRPC registers RiskService on a gRPC server.
func RegisterGRPC(srv *grpc.Server, engine *risk.Engine) {
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "risk.v1.RiskService",
		HandlerType: (*RiskGRPCService)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "VerifyEvent",
				Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(GRPCVerifyRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return srv.(RiskGRPCService).VerifyEvent(ctx, in)
					}
					info := &grpc.UnaryServerInfo{Server: srv, FullMethod: "/risk.v1.RiskService/VerifyEvent"}
					return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
						return srv.(RiskGRPCService).VerifyEvent(ctx, req.(*GRPCVerifyRequest))
					})
				},
			},
		},
	}, &riskGRPCImpl{engine: engine})
}
