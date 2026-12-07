require "spec"
require "../../src/filament"

# Regression: the FQL compiler's stack register allocator popped the result
# register of 'not' and of comparisons, so the next allocation overwrote it.
# For example 'tcp and not tcp' matched every TCP packet.
describe "FQL compiler register allocation" do
  # Ethernet / IPv4 / TCP, 192.168.1.50:1234 -> 8.8.8.8:443, SYN
  raw_bytes = Bytes[
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00,
    0x45, 0x00, 0x00, 0x28,
    0x00, 0x01, 0x40, 0x00,
    0x40, 0x06, 0x00, 0x00,
    0xc0, 0xa8, 0x01, 0x32,
    0x08, 0x08, 0x08, 0x08,
    0x04, 0xd2, 0x01, 0xbb,
    0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00,
    0x50, 0x02, 0x20, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ]

  raw_pkt = Filament::Capture::RawPacket.new(
    data: raw_bytes,
    timestamp: Time.utc,
    original_length: raw_bytes.size.to_u32,
    capture_length: raw_bytes.size.to_u32,
    link_type: Filament::Capture::LinkType::Ethernet
  )

  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer2::EthernetDissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer3::IPv4Dissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer4::TcpDissector.new)

  decoded = Filament::Dissect::DecodedPacket.decode(raw_pkt)

  {
    "tcp and not tcp"                                        => false,
    "tcp and not udp"                                        => true,
    "not tcp or udp"                                         => false,
    "tcp and not (tcp.dst_port == 443)"                      => false,
    "tcp and not (tcp.dst_port == 80)"                       => true,
    "tcp.dst_port == 443 and tcp.src_port == 1234"           => true,
    "tcp.dst_port == 443 and tcp.src_port == 9999"           => false,
    "(tcp.dst_port == 80 or tcp.dst_port == 443) and tcp"    => true,
    "not (tcp.dst_port == 80) and not (tcp.dst_port == 443)" => false,
    "not not tcp"                                            => true,
  }.each do |query, expected|
    it "evaluates '#{query}' as #{expected}" do
      ast = Filament::Filter::Parser.parse(query)
      compiled = Filament::Filter::Compiler.compile(ast)
      Filament::Filter::FilterVM.match?(compiled, decoded).should eq(expected)
    end
  end
end

# ip.addr, ipv6.addr, tcp.port and udp.port are documented in
# docs/fql_reference.md as matching either direction, but no dissector sets
# them, so every filter on them used to match nothing ('!=' matched all).
describe "FQL either-direction fields" do
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer2::EthernetDissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer3::IPv4Dissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer4::TcpDissector.new)

  # Ethernet / IPv4 / TCP, 192.168.1.50:1234 -> 8.8.8.8:443, SYN
  raw_bytes = Bytes[
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
    0xc0, 0xa8, 0x01, 0x32, 0x08, 0x08, 0x08, 0x08,
    0x04, 0xd2, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]
  decoded = Filament::Dissect::DecodedPacket.decode(Filament::Capture::RawPacket.new(
    data: raw_bytes,
    timestamp: Time.utc,
    original_length: raw_bytes.size.to_u32,
    capture_length: raw_bytes.size.to_u32,
    link_type: Filament::Capture::LinkType::Ethernet
  ))

  {
    "tcp.port == 443"                                => true,
    "tcp.port == 1234"                               => true,
    "tcp.port == 80"                                 => false,
    "tcp.port == 80 or tcp.port == 443"              => true,
    "tcp.port != 80"                                 => true,
    "tcp.port != 443"                                => false,
    "tcp.port > 1000"                                => true,
    "443 == tcp.port"                                => true,
    "tcp.port"                                       => true,
    "udp.port == 443"                                => false,
    "ip.addr == 8.8.8.8"                             => true,
    "ip.addr == 192.168.1.50"                        => true,
    "ip.addr == 10.0.0.1"                            => false,
    "ip.addr != 8.8.8.8"                             => false,
    "ip.addr in 8.0.0.0/8"                           => true,
    "ip.addr in 10.0.0.0/8"                          => false,
    "tcp and ip.addr == 8.8.8.8 and tcp.port == 443" => true,
    "not (ip.addr == 8.8.8.8)"                       => false,
  }.each do |query, expected|
    it "evaluates '#{query}' as #{expected}" do
      compiled = Filament::Filter::Compiler.compile(Filament::Filter::Parser.parse(query))
      Filament::Filter::FilterVM.match?(compiled, decoded).should eq(expected)
    end
  end
end

# Regression: protocol presence compared the keyword with the layer's
# protocol name, so the short keywords the parser accepts (eth, ssl, bootp,
# ws) never matched, and neither did vlan (VLAN tags are decoded inside the
# Ethernet layer).
describe "FQL protocol keywords" do
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer2::EthernetDissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer3::IPv4Dissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer4::TcpDissector.new)

  make_packet = ->(bytes : Bytes) do
    Filament::Dissect::DecodedPacket.decode(Filament::Capture::RawPacket.new(
      data: bytes,
      timestamp: Time.utc,
      original_length: bytes.size.to_u32,
      capture_length: bytes.size.to_u32,
      link_type: Filament::Capture::LinkType::Ethernet
    ))
  end
  ip_tcp = Bytes[
    0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
    0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
    0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]
  macs = Bytes[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]
  plain = make_packet.call(macs + Bytes[0x08, 0x00] + ip_tcp)
  tagged = make_packet.call(macs + Bytes[0x81, 0x00, 0x00, 0x64, 0x08, 0x00] + ip_tcp)

  ws_pkt = Filament::Dissect::DecodedPacket.new(
    Filament::Capture::RawPacket.new(
      data: Bytes.new(2, 0_u8),
      timestamp: Time.utc,
      original_length: 2_u32,
      capture_length: 2_u32,
      link_type: Filament::Capture::LinkType::Ethernet
    ),
    [
      Filament::Dissect::DissectResult.new(Filament::Dissect::Protocol::Tls, 0_u32, 0_u32),
      Filament::Dissect::DissectResult.new(Filament::Dissect::Protocol::Dhcp, 0_u32, 0_u32),
      Filament::Dissect::DissectResult.new(Filament::Dissect::Protocol::WebSocket, 0_u32, 0_u32),
    ],
    1_u64
  )

  {
    {"eth", plain, true},
    {"ethernet", plain, true},
    {"eth and tcp", plain, true},
    {"ip", plain, true},
    {"vlan", plain, false},
    {"vlan", tagged, true},
    {"vlan and tcp.dst_port == 80", tagged, true},
    {"ssl", ws_pkt, true},
    {"tls", ws_pkt, true},
    {"bootp", ws_pkt, true},
    {"ws", ws_pkt, true},
    {"websocket", ws_pkt, true},
    {"ssl", plain, false},
    {"udp", plain, false},
  }.each do |query, pkt, expected|
    it "evaluates '#{query}' as #{expected}" do
      compiled = Filament::Filter::Compiler.compile(Filament::Filter::Parser.parse(query))
      Filament::Filter::FilterVM.match?(compiled, pkt).should eq(expected)
    end
  end
end
