require "../spec_helper"

# Regression: udp.length is stored as UInt32, but DissectResult#uint16?
# only accepted UInt16/UInt8, so every plain UDP summary line read "Len=0".
describe Filament::Dissect::DecodedPacket do
  it "shows the real UDP length in the summary line" do
    pcap = File.tempfile("filament_udp_summary", ".pcap")
    Filament::Capture::PcapWriter.open(pcap.path) do |writer|
      frame = Bytes[
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x21, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00,
        0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
        0x9c, 0x40, 0x27, 0x0f, 0x00, 0x0d, 0x00, 0x00, # 40000 -> 9999, length 13
        0x68, 0x65, 0x6c, 0x6c, 0x6f,                   # "hello"
      ]
      writer.write_packet(frame, Time.utc(2026, 1, 1))
    end

    summaries = [] of String
    Filament::Engine.new.run_pcap(pcap.path) { |pkt| summaries << pkt.summary }
    summaries.size.should eq(1)
    summaries[0].should contain("UDP")
    summaries[0].should contain("Len=13")
  ensure
    pcap.try &.delete
  end

  it "reads widened 16-bit fields through uint16? and rejects out-of-range ones" do
    fields = {} of String => Filament::Dissect::FieldValue
    fields["a"] = 13_u32
    fields["b"] = 70000_u32
    fields["c"] = 80
    res = Filament::Dissect::DissectResult.new(
      Filament::Dissect::Protocol::Udp, 0_u32, 0_u32, fields)
    res.uint16?("a").should eq(13_u16)
    res.uint16?("b").should be_nil
    res.uint16?("c").should eq(80_u16)
  end
end
