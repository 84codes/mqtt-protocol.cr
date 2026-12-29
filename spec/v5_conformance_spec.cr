require "./spec_helper"

# Rules in the MQTT 5.0 specification that are checked with raw packets, as
# the constructors refuse to build most of them.
private def read(hex : String, version = MQTT::Protocol::Version::V5, max_packet_size : UInt32? = nil)
  MQTT::Protocol::IO.for(version, IO::Memory.new(hex.hexbytes), max_packet_size).read_packet
end

private def expect_reason(reason_code : Int32, hex : String)
  ex = expect_raises(MQTT::Protocol::Error::PacketDecode) { read(hex) }
  ex.reason_code.should eq reason_code
end

private def subscribe(filter : String, options = 0, properties = "00") : String
  body = "0001#{properties}%04x#{filter.to_slice.hexstring}%02x" % {filter.bytesize, options}
  "82%02x#{body}" % (body.size // 2)
end

private def unsubscribe(filter : String, properties = "00") : String
  body = "0001#{properties}%04x#{filter.to_slice.hexstring}" % filter.bytesize
  "a2%02x#{body}" % (body.size // 2)
end

describe "MQTT 5.0 conformance" do
  it "reads and writes a DISCONNECT with Bad authentication method (Table 2-6)" do
    packet = read("e0018c").as(MQTT::Protocol::Disconnect)
    packet.reason_code.bad_authentication_method?.should be_true
    mio = IO::Memory.new
    MQTT::Protocol::IO.v5(mio).write_packet(packet)
    mio.to_slice.hexstring.should eq "e0018c"
  end

  describe "shared subscriptions" do
    it "rejects No Local [MQTT-3.8.3-4]" do
      expect_reason 0x82, subscribe("$share/g/a", options: 0b0100)
      read(subscribe("a", options: 0b0100)).should be_a MQTT::Protocol::Subscribe
    end

    {"$share/", "$share/g", "$share//a", "$share/g/", "$share/+/a", "$share/#"}.each do |filter|
      it "rejects the filter #{filter} [MQTT-4.8.2-1] [MQTT-4.8.2-2]" do
        expect_reason 0x81, subscribe(filter)
        expect_reason 0x81, unsubscribe(filter)
      end

      it "accepts the filter #{filter} on v3, which has no shared subscriptions" do
        v3 = MQTT::Protocol::Version::V3_1_1
        read(subscribe(filter, properties: ""), v3).should be_a MQTT::Protocol::Subscribe
        read(unsubscribe(filter, properties: ""), v3).should be_a MQTT::Protocol::Unsubscribe
      end
    end

    {"$share/g/a", "$share/g/#", "$share/g/+/b", "$share/g//", "$share/å/a", "$share", "$shared/a"}.each do |filter|
      it "accepts the filter #{filter}" do
        read(subscribe(filter)).as(MQTT::Protocol::Subscribe).topic_filters.map(&.topic).should eq [filter]
        read(unsubscribe(filter)).as(MQTT::Protocol::Unsubscribe).topic_filters.should eq [filter]
      end
    end
  end

  it "rejects Topic Alias 0 as Topic Alias invalid (3.3.2.3.4)" do
    expect_reason 0x94, "300700016103230000"
  end

  it "rejects a requested QoS of 3 as a Protocol Error (3.8.3.1)" do
    expect_reason 0x82, subscribe("a", options: 3)
  end

  it "rejects an empty Response Topic [MQTT-4.7.3-1]" do
    expect_reason 0x82, "300700016103080000"
    expect_raises(ArgumentError, /response_topic/) { MQTT::Protocol::PublishProperties.new(response_topic: "") }
    expect_raises(ArgumentError, /response_topic/) { MQTT::Protocol::WillProperties.new(response_topic: "") }
  end

  it "rejects a SUBACK and an UNSUBACK without reason codes [MQTT-3.9.3-2] [MQTT-3.11.3-2]" do
    expect_reason 0x82, "9003000100"
    expect_reason 0x82, "b003000100"
  end

  describe "maximum packet size" do
    # 10 bytes in total, 8 of them after the fixed header
    publish = "30080001610000000000"

    it "counts the fixed header (2.1.4)" do
      read(publish, max_packet_size: 10u32).should be_a MQTT::Protocol::Publish
      ex = expect_raises(MQTT::Protocol::Error::PacketTooLarge, "packet_max_size=9 got=10") do
        read(publish, max_packet_size: 9u32)
      end
      ex.reason_code.should eq 0x95
    end

    it "allows the largest remaining length by default" do
      io = MQTT::Protocol::IO.v5(IO::Memory.new(Bytes[0xff, 0xff, 0xff, 0x7f]))
      io.read_remaining_length.should eq MQTT::MAX_PAYLOAD_SIZE
    end
  end

  describe "a CONNECT for another version than the IO is pinned to" do
    v3_connect = "100d00044d5154540402003c000161"
    v5_connect = "100e00044d5154540502003c00000161"

    it "is an Unsupported Protocol Version (3.1.2.2)" do
      ex = expect_raises(MQTT::Protocol::Error::PacketDecode) { read(v3_connect) }
      ex.reason_code.should eq 0x84
    end

    it "is a Protocol Error once the connection has had a CONNECT [MQTT-3.1.0-2]" do
      io = MQTT::Protocol::IO.v5(IO::Memory.new((v5_connect + v3_connect).hexbytes))
      io.read_connect
      ex = expect_raises(MQTT::Protocol::Error::PacketDecode) { io.read_packet }
      ex.reason_code.should eq 0x82
    end
  end
end
