package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	ms "github.com/enfein/mieru/v3/apis/server"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	mc "github.com/metacubex/mihomo/constant"
	mihomo "github.com/metacubex/mihomo/listener/mieru"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	udpnat "github.com/sagernet/sing/common/udpnat2"
	"google.golang.org/protobuf/proto"
)

// The Mihomo protocol handler hands authenticated streams and datagrams to the
// same router and connection tracker as native sing-box inbounds.
type mieruOptions struct {
	Listen    string `json:"listen"`
	Port      int32  `json:"listen_port"`
	Transport string `json:"transport"`
	Users     []struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	} `json:"users"`
}
type mieruInbound struct {
	inbound.Adapter
	server ms.Server
	router adapter.Router
	ctx    context.Context
	cancel context.CancelFunc
}

func newMieru(ctx context.Context, router adapter.Router, _ log.ContextLogger, tag string, o mieruOptions) (adapter.Inbound, error) {
	transport, ok := pb.TransportProtocol_value[strings.ToUpper(o.Transport)]
	if !ok || (o.Transport != "tcp" && o.Transport != "udp") {
		return nil, errors.New("invalid mieru transport")
	}
	cfg := &pb.ServerConfig{ListenIPAddress: &o.Listen, PortBindings: []*pb.PortBinding{{Port: &o.Port, Protocol: pb.TransportProtocol(transport).Enum()}}}
	for _, u := range o.Users {
		cfg.Users = append(cfg.Users, &pb.User{Name: proto.String(u.Name), Password: proto.String(u.Password)})
	}
	server := ms.NewServer()
	if err := server.Store(&ms.ServerConfig{Config: cfg}); err != nil {
		return nil, fmt.Errorf("invalid mieru configuration: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	return &mieruInbound{inbound.NewAdapter("mieru", tag), server, router, ctx, cancel}, nil
}
func (i *mieruInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if err := i.server.Start(); err != nil {
		return err
	}
	scope.Add(func() error { i.cancel(); return i.server.Stop() })
	go func() {
		for i.ctx.Err() == nil {
			conn, req, err := i.server.Accept()
			if err != nil {
				if !i.server.IsRunning() {
					return
				}
				continue
			}
			go func() {
				defer conn.Close()
				stop := context.AfterFunc(i.ctx, func() { conn.Close() })
				defer stop()
				session := &mieruSession{in: i}
				defer func() {
					if session.udp != nil {
						session.udp.Purge()
					}
				}()
				mihomo.Handle(conn, session, req)
			}()
		}
	}()
	return nil
}

// Each authenticated logical session owns its UDP association and reply writer.
type mieruSession struct {
	in       *mieruInbound
	udp      *udpnat.Service
	metadata adapter.InboundContext
}

func (s *mieruSession) route(m *mc.Metadata) adapter.InboundContext {
	return adapter.InboundContext{Inbound: s.in.Tag(), InboundType: "mieru", User: m.InUser, Source: M.SocksaddrFrom(m.SrcIP.Unmap(), m.SrcPort), Destination: M.ParseSocksaddr(m.RemoteAddress())}
}
func (s *mieruSession) HandleTCPConn(c net.Conn, m *mc.Metadata) {
	done := make(chan struct{})
	s.in.router.RouteConnectionEx(s.in.ctx, c, s.route(m), func(error) { close(done) })
	select {
	case <-done:
	case <-s.in.ctx.Done():
	}
}
func (s *mieruSession) NatTable() mc.NatTable { return nil }
func (s *mieruSession) HandleUDPPacket(p mc.UDPPacket, m *mc.Metadata) {
	defer p.Drop()
	meta := s.route(m)
	if s.udp == nil {
		s.metadata = meta
		s.udp = udpnat.New(s, func(M.Socksaddr, M.Socksaddr, any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, s.in.ctx, mieruReply{p}, nil
		}, 30*time.Second, true)
	}
	s.udp.NewPacket([][]byte{p.Data()}, meta.Source, meta.Destination, nil)
}
func (s *mieruSession) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, src, dst M.Socksaddr, close N.CloseHandlerFunc) {
	metadata := s.metadata
	metadata.Source, metadata.Destination = src, dst
	s.in.router.RoutePacketConnectionEx(ctx, c, metadata, close)
}

type mieruReply struct{ p mc.UDPPacket }

func (w mieruReply) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	defer b.Release()
	_, err := w.p.WriteBack(b.Bytes(), dst)
	return err
}
