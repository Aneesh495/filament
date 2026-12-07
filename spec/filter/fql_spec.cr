require "../spec_helper"
require "../../src/filament/filter/lexer"
require "../../src/filament/filter/parser"
require "../../src/filament/filter/type_checker"
require "../../src/filament/filter/compiler"
require "../../src/filament/filter/vm"
require "../../src/filament/dissect/layer2/ethernet"
require "../../src/filament/dissect/layer3/ipv4"
require "../../src/filament/dissect/layer4/tcp"

describe Filament::Filter::Lexer do
  it "scans identifiers, operators, numbers, and CIDR blocks" do
    input = "ip.src in 10.0.0.0/8 and tcp.dst_port == 443"
    lexer = Filament::Filter::Lexer.new(input)

    tokens = [] of Filament::Filter::Token
    loop do
      tok = lexer.next_token
      tokens << tok
      break if tok.type == Filament::Filter::TokenType::Eof
    end

    types = tokens.map(&.type)
    types.should eq([
      Filament::Filter::TokenType::Ident,
      Filament::Filter::TokenType::In,
      Filament::Filter::TokenType::Cidr,
      Filament::Filter::TokenType::And,
      Filament::Filter::TokenType::Ident,
      Filament::Filter::TokenType::Eq,
      Filament::Filter::TokenType::Number,
      Filament::Filter::TokenType::Eof,
    ])
  end
end

describe Filament::Filter::Parser do
  it "respects operator precedence between AND and OR" do
    # a or b and c should parse as (a or (b and c))
    ast = Filament::Filter::Parser.parse("tcp or udp and dns")
    ast.should_not be_nil

    bin = ast.as(Filament::Filter::BinaryOpExpr)
    bin.op.should eq(Filament::Filter::TokenType::Or)
    bin.right.is_a?(Filament::Filter::BinaryOpExpr).should be_true
  end

  it "parses grouped parentheses overriding natural precedence" do
    # (a or b) and c
    ast = Filament::Filter::Parser.parse("(tcp or udp) and dns")
    ast.should_not be_nil

    bin = ast.as(Filament::Filter::BinaryOpExpr)
    bin.op.should eq(Filament::Filter::TokenType::And)
    bin.left.is_a?(Filament::Filter::BinaryOpExpr).should be_true
  end

  # Regression: tokens after a complete expression were silently dropped,
  # so these filters ran as their first clause instead of being rejected.
  [
    "tcp.dst_port == 80 udp",
    "tcp tcp",
    "tcp )",
    "tcp_and(",
    "(tcp) udp",
    "tcp.dst_port == 80 junk garbage",
  ].each do |query|
    it "rejects trailing tokens in '#{query}'" do
      expect_raises(Filament::Filter::ParserError, /trailing token/) do
        Filament::Filter::Parser.parse(query)
      end
    end
  end

  # Regression: hex literals and out-of-range integers silently became 0.
  {"0x50" => 80_i64, "0X1bb" => 443_i64, "0x0800" => 2048_i64, "80" => 80_i64, "010" => 10_i64}.each do |text, value|
    it "parses integer literal #{text} as #{value}" do
      ast = Filament::Filter::Parser.parse("tcp.dst_port == #{text}").as(Filament::Filter::BinaryOpExpr)
      ast.right.as(Filament::Filter::NumberLiteralExpr).value.should eq(value)
    end
  end

  ["0x", "99999999999999999999"].each do |text|
    it "rejects invalid integer literal #{text}" do
      expect_raises(Filament::Filter::ParserError, /Invalid integer literal/) do
        Filament::Filter::Parser.parse("tcp.dst_port == #{text}")
      end
    end
  end

  it "still accepts complete expressions" do
    ["tcp", "(tcp or udp) and dns", "not (tcp)", "tcp.dst_port == 80 and udp"].each do |query|
      Filament::Filter::Parser.parse(query).should_not be_nil
    end
  end
end

describe Filament::Filter::FilterVM do
  # Create a synthetic decoded packet with Ethernet, IPv4, TCP (dst_port 443)
  raw_bytes = Bytes[
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00, # IPv4
    0x45, 0x00, 0x00, 0x28,
    0x00, 0x01, 0x40, 0x00,
    0x40, 0x06, 0x00, 0x00, # Proto 6 (TCP)
    0xc0, 0xa8, 0x01, 0x32, # 192.168.1.50
    0x08, 0x08, 0x08, 0x08, # 8.8.8.8
    0x04, 0xd2, 0x01, 0xbb, # 1234 -> 443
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

  # Register dissectors in global registry
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer2::EthernetDissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer3::IPv4Dissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer4::TcpDissector.new)

  decoded = Filament::Dissect::DecodedPacket.decode(raw_pkt)

  it "matches protocol presence query 'tcp'" do
    ast = Filament::Filter::Parser.parse("tcp")
    compiled = Filament::Filter::Compiler.compile(ast)
    Filament::Filter::FilterVM.match?(compiled, decoded).should be_true
  end

  it "rejects protocol presence query 'udp'" do
    ast = Filament::Filter::Parser.parse("udp")
    compiled = Filament::Filter::Compiler.compile(ast)
    Filament::Filter::FilterVM.match?(compiled, decoded).should be_false
  end

  it "evaluates port comparison 'tcp.dst_port == 443'" do
    ast = Filament::Filter::Parser.parse("tcp.dst_port == 443")
    compiled = Filament::Filter::Compiler.compile(ast)
    Filament::Filter::FilterVM.match?(compiled, decoded).should be_true
  end

  it "evaluates compound filter 'tcp and tcp.dst_port == 443'" do
    ast = Filament::Filter::Parser.parse("tcp and tcp.dst_port == 443")
    compiled = Filament::Filter::Compiler.compile(ast)
    Filament::Filter::FilterVM.match?(compiled, decoded).should be_true
  end

  it "rejects failing compound filter 'tcp and tcp.dst_port == 80'" do
    ast = Filament::Filter::Parser.parse("tcp and tcp.dst_port == 80")
    compiled = Filament::Filter::Compiler.compile(ast)
    Filament::Filter::FilterVM.match?(compiled, decoded).should be_false
  end

  {
    "eth.type == 0x0800"    => true,
    "eth.type == 0x86dd"    => false,
    "tcp.dst_port == 0x1bb" => true,
    "tcp.dst_port == 0"     => false,
  }.each do |query, expected|
    it "evaluates hex literal query '#{query}' as #{expected}" do
      compiled = Filament::Filter::Compiler.compile(Filament::Filter::Parser.parse(query))
      Filament::Filter::FilterVM.match?(compiled, decoded).should eq(expected)
    end
  end

  # Regression: 'in <CIDR>' never matched because the VM read an unrelated
  # constant instead of the CIDR operand register.
  {
    "ip.src in 192.168.0.0/16"                                => true,
    "ip.src in 192.168.1.50/32"                               => true,
    "ip.dst in 8.0.0.0/8"                                     => true,
    "ip.src in 10.0.0.0/8"                                    => false,
    "ip.src in 192.168.0.0/16 and not (ip.dst in 10.0.0.0/8)" => true,
    "ip.src in 192.168.0.0/16 and tcp.dst_port == 443"        => true,
    "ip.src in 0.0.0.0/0"                                     => true,
  }.each do |query, expected|
    it "evaluates CIDR membership '#{query}' as #{expected}" do
      ast = Filament::Filter::Parser.parse(query)
      compiled = Filament::Filter::Compiler.compile(ast)
      Filament::Filter::FilterVM.match?(compiled, decoded).should eq(expected)
    end
  end
end

# Regression: field lookup picked the layer from the field prefix, so fields
# whose prefix is not their layer's protocol name were unreachable: vlan.*
# (set by the Ethernet dissector) and ws.* (WebSocket layer) never matched.
describe "FQL field lookup" do
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer2::EthernetDissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer3::IPv4Dissector.new)
  Filament::Dissect::DissectorRegistry.instance.register(Filament::Dissect::Layer4::TcpDissector.new)

  vlan_bytes = Bytes[
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x81, 0x00, 0xa0, 0x64, 0x08, 0x00, # 802.1Q PCP 5, VID 100, inner IPv4
    0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
    0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
    0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]
  vlan_pkt = Filament::Dissect::DecodedPacket.decode(Filament::Capture::RawPacket.new(
    data: vlan_bytes,
    timestamp: Time.utc,
    original_length: vlan_bytes.size.to_u32,
    capture_length: vlan_bytes.size.to_u32,
    link_type: Filament::Capture::LinkType::Ethernet
  ))

  ws_fields = Hash(String, Filament::Dissect::FieldValue).new
  ws_fields["ws.opcode"] = 1_u32
  ws_pkt = Filament::Dissect::DecodedPacket.new(
    Filament::Capture::RawPacket.new(
      data: Bytes.new(2, 0_u8),
      timestamp: Time.utc,
      original_length: 2_u32,
      capture_length: 2_u32,
      link_type: Filament::Capture::LinkType::Ethernet
    ),
    [Filament::Dissect::DissectResult.new(Filament::Dissect::Protocol::WebSocket, 0_u32, 0_u32, ws_fields)],
    1_u64
  )

  {
    {"vlan.id == 100", vlan_pkt, true},
    {"vlan.pcp == 5", vlan_pkt, true},
    {"vlan.id == 200", vlan_pkt, false},
    {"vlan.id == 100 and tcp.dst_port == 80", vlan_pkt, true},
    {"ip.src == 10.0.0.1", vlan_pkt, true},
    {"ws.opcode == 1", ws_pkt, true},
    {"ws.opcode == 2", ws_pkt, false},
    {"no_dot_field", vlan_pkt, false},
  }.each do |query, pkt, expected|
    it "evaluates '#{query}' as #{expected}" do
      compiled = Filament::Filter::Compiler.compile(Filament::Filter::Parser.parse(query))
      Filament::Filter::FilterVM.match?(compiled, pkt).should eq(expected)
    end
  end
end
