require "../spec_helper"
require "../../src/filament/cli/runner"

# Regression: bad command-line input used to crash with an unhandled
# exception and stack trace (unknown flag, missing value, malformed filter,
# non-PCAP file). It now reports a one-line error and a non-zero status.
describe Filament::Cli::Runner do
  pcap = File.tempfile("filament_cli", ".pcap")
  Filament::Capture::PcapWriter.open(pcap.path) do |writer|
    eth_ipv4_tcp = Bytes[
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
      0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
      0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
      0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
    writer.write_packet(eth_ipv4_tcp, Time.utc(2026, 1, 1))
  end
  not_pcap = File.tempfile("filament_cli_bad", ".pcap")
  File.write(not_pcap.path, "this is not a capture file")

  it "returns 0 for a valid run" do
    Filament::Cli::Runner.run(["-r", pcap.path, "-Y", "tcp.dst_port == 80"]).should eq(0)
  end

  it "rejects an unknown option" do
    Filament::Cli::Runner.run(["-r", pcap.path, "--bogus"]).should eq(2)
  end

  it "rejects an option missing its value" do
    Filament::Cli::Runner.run(["-r"]).should eq(2)
  end

  it "rejects a non-numeric --count" do
    Filament::Cli::Runner.run(["-r", pcap.path, "-c", "abc"]).should eq(2)
  end

  it "rejects a malformed filter expression" do
    Filament::Cli::Runner.run(["-r", pcap.path, "-Y", "tcp and"]).should eq(2)
  end

  it "rejects a filter with trailing tokens" do
    Filament::Cli::Runner.run(["-r", pcap.path, "-Y", "tcp.dst_port == 80 udp"]).should eq(2)
  end

  it "rejects --bpf without a live interface" do
    Filament::Cli::Runner.run(["-r", pcap.path, "-f", "tcp port 80"]).should eq(2)
  end

  it "reports a live capture device that cannot be opened instead of crashing" do
    Filament::Cli::Runner.run(["-i", "filament-no-such-dev0", "-c", "1"]).should eq(1)
  end

  it "accepts the documented --no-color flag" do
    Filament::Cli::Runner.run(["-r", pcap.path, "--no-color"]).should eq(0)
  end

  it "colours packet lines only on a terminal without NO_COLOR" do
    Filament::Cli::Runner.default_color?(true, nil).should be_true
    Filament::Cli::Runner.default_color?(true, "").should be_true
    Filament::Cli::Runner.default_color?(true, "1").should be_false
    Filament::Cli::Runner.default_color?(false, nil).should be_false
  end

  it "reports a non-PCAP input file as an error" do
    Filament::Cli::Runner.run(["-r", not_pcap.path]).should eq(1)
  end
end

# Regression: the packet limit was checked only after a packet had been
# decoded, so `-c 0` still read (and printed) the first packet.
describe "Filament::Engine#run_pcap packet limit" do
  pcap = File.tempfile("filament_count", ".pcap")
  Filament::Capture::PcapWriter.open(pcap.path) do |writer|
    frame = Bytes[
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
      0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
      0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
      0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x50, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
    3.times { |i| writer.write_packet(frame, Time.utc(2026, 1, 1, 0, 0, i)) }
  end

  {0_u64 => 0, 1_u64 => 1, 2_u64 => 2, 3_u64 => 3, 10_u64 => 3}.each do |limit, expected|
    it "reads #{expected} packet(s) with max_packets #{limit}" do
      engine = Filament::Engine.new
      seen = 0
      engine.run_pcap(pcap.path, max_packets: limit) { |_| seen += 1 }
      seen.should eq(expected)
      engine.packets_processed.should eq(expected.to_u64)
    end
  end

  it "reads every packet without a limit" do
    engine = Filament::Engine.new
    engine.run_pcap(pcap.path) { |_| }
    engine.packets_processed.should eq(3_u64)
  end
end
