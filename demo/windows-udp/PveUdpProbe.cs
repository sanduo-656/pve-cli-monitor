// Original isolated test fixture. No service registration, network exposure or user-data logging.
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class PveUdpProbe {
    static int Main(string[] args) {
        int port, seconds;
        if (args.Length != 2 || !int.TryParse(args[0], out port) || port < 49152 || port > 65535
            || !int.TryParse(args[1], out seconds) || seconds < 60 || seconds > 900) return 2;
        string root = AppDomain.CurrentDomain.BaseDirectory;
        DateTime end = DateTime.UtcNow.AddSeconds(seconds);
        UdpClient udp = null;
        try {
            udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
            udp.Client.ReceiveTimeout = 150;
            while (DateTime.UtcNow < end && !File.Exists(Path.Combine(root, "stop.flag"))) {
                if (udp != null && File.Exists(Path.Combine(root, "unbind.flag"))) { udp.Close(); udp = null; }
                if (udp == null) { Thread.Sleep(150); continue; }
                try {
                    IPEndPoint peer = new IPEndPoint(IPAddress.Loopback, 0);
                    byte[] request = udp.Receive(ref peer);
                    if (IPAddress.IsLoopback(peer.Address) && Encoding.ASCII.GetString(request) == "PVE-UDP-DEMO?") {
                        byte[] reply = Encoding.ASCII.GetBytes("PVE-UDP-DEMO-v1"); udp.Send(reply, reply.Length, peer);
                    }
                } catch (SocketException ex) { if (ex.SocketErrorCode != SocketError.TimedOut) return 3; }
            }
            return 0;
        } catch { return 1; }
        finally { if (udp != null) udp.Close(); }
    }
}
