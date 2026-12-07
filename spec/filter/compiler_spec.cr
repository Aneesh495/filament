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
