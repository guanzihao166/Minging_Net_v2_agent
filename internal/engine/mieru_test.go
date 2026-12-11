package engine

import (
	"context"
	mc "github.com/enfein/mieru/v3/apis/client"
	mu "github.com/enfein/mieru/v3/apis/common"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMieruMeteredRoundTrip(t *testing.T) {
	echo := startEcho(t, "authenticated mieru")
	for _, transport := range []pb.TransportProtocol{pb.TransportProtocol_TCP, pb.TransportProtocol_UDP} {
		t.Run(transport.String(), func(t *testing.T) {
			in := fixtureInbound(t, "mieru")
			in.Config.TLS = false
			in.Config.Transport = strings.ToLower(transport.String())
			control := &fixtureController{}
			meteredServer(t, in, control)
			client := mc.NewClient()
			profile := &pb.ClientProfile{ProfileName: proto.String("meter"), User: &pb.User{Name: proto.String("1"), Password: &in.Users[0].Credential.Password}, Servers: []*pb.ServerEndpoint{{IpAddress: &in.ListenHost, PortBindings: []*pb.PortBinding{{Port: proto.Int32(int32(in.Port)), Protocol: transport.Enum()}}}}}
			if err := client.Store(&mc.ClientConfig{Profile: profile}); err != nil {
				t.Fatal(err)
			}
			if err := client.Start(); err != nil {
				t.Fatal(err)
			}
			defer client.Stop()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			addr, err := net.ResolveTCPAddr("tcp", echo.http)
			if err != nil {
				t.Fatal(err)
			}
			tcp, err := client.DialContext(ctx, addr)
			if err != nil {
				t.Fatal(err)
			}
			httpThrough(t, tcp, "authenticated mieru")
			udp, err := client.DialContext(ctx, echo.udp)
			if err != nil {
				t.Fatal(err)
			}
			udpRoundTrip(t, mu.NewUDPAssociateWrapper(mu.NewPacketOverStreamTunnel(udp)), echo.udp, []byte("metered datagram"))
			control.mu.Lock()
			defer control.mu.Unlock()
			if control.grants < 2 || control.leases < 2 || !control.sources["127.0.0.1"] {
				t.Fatalf("missing shared metering: %d leases %d grants %v", control.leases, control.grants, control.sources)
			}
		})
	}
}
