package engine

import (
	"context"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/egress"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/website"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"net"
)

// Only package-local tests can set this context key. There is no wire/config
// option that removes the production private-address egress restriction.
type egressTestKey struct{}
type meteredDirect struct {
	adapter.Outbound
	life         adapter.Lifecycle
	connections  adapter.ConnectionManager
	allowPrivate bool
}

func (d *meteredDirect) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return d.life.Start(stage, scope)
}

type inspectedFlow interface {
	WebsiteAction(observed, target, protocol string) string
}

func (d *meteredDirect) NewConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if flow, ok := conn.(inspectedFlow); ok {
		protocol := website.PageProtocol(m.Protocol, m.Destination.Port)
		switch flow.WebsiteAction(m.Domain, m.Destination.Fqdn, protocol) {
		case "page":
			if err := N.ReportHandshakeSuccess(conn); err != nil {
				N.CloseOnHandshakeFailure(conn, onClose, err)
				return
			}
			var html string
			if notice, ok := conn.(interface{ WebsitePage() string }); ok {
				html = notice.WebsitePage()
			}
			err := website.WritePage(ctx, conn, protocol, html)
			conn.Close()
			if onClose != nil {
				onClose(err)
			}
			return
		case "block":
			N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
			return
		}
	}
	d.connections.NewConnection(ctx, d, conn, m, onClose)
}

func (d *meteredDirect) NewPacketConnection(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if flow, ok := conn.(inspectedFlow); ok && flow.WebsiteAction(m.Domain, m.Destination.Fqdn, "udp") != "allow" {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	d.connections.NewPacketConnection(ctx, d, conn, m, onClose)
}
func resolveDestination(ctx context.Context, d M.Socksaddr, allowPrivate bool) (M.Socksaddr, error) {
	host := d.Fqdn
	if d.IsIP() {
		host = d.Addr.String()
	}
	ip, e := egress.Resolve(ctx, host, allowPrivate)
	if e != nil {
		return d, e
	}
	d.Addr = ip
	d.Fqdn = ""
	return d, nil
}
func (d *meteredDirect) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	target, e := resolveDestination(ctx, destination, d.allowPrivate)
	if e != nil {
		return nil, e
	}
	return d.Outbound.DialContext(ctx, network, target)
}
func (d *meteredDirect) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	target, e := resolveDestination(ctx, destination, d.allowPrivate)
	if e != nil {
		return nil, e
	}
	c, e := d.Outbound.ListenPacket(ctx, target)
	if e != nil {
		return nil, e
	}
	return &egressPacket{PacketConn: c, ctx: ctx, allowPrivate: d.allowPrivate}, nil
}

type egressPacket struct {
	net.PacketConn
	ctx          context.Context
	allowPrivate bool
}

func (c *egressPacket) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := M.ParseSocksaddr(addr.String())
	target, e := resolveDestination(c.ctx, destination, c.allowPrivate)
	if e != nil {
		return 0, e
	}
	return c.PacketConn.WriteTo(p, target.UDPAddr())
}
