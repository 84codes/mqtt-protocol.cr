require "./spec_helper"

# A packet that can't be encoded must fail before its first byte: a partial
# packet on a live socket misframes everything written after it.
private def expect_nothing_written(version : MQTT::Protocol::Version, packet : MQTT::Protocol::Packet)
  mio = IO::Memory.new
  expect_raises(MQTT::Protocol::Error::PacketEncode) do
    MQTT::Protocol::IO.for(version, mio).write_packet(packet)
  end
  mio.size.should eq 0
end

private def too_long(char = 'a')
  char.to_s * (MQTT::Protocol::IO::MAX_FIELD_BYTESIZE + 1)
end

describe "encoding a packet that can't be encoded" do
  {MQTT::Protocol::Version::V3_1_1, MQTT::Protocol::Version::V5}.each do |version|
    it "raises before writing an empty SUBSCRIBE (#{version})" do
      packet = MQTT::Protocol::Subscribe.new([] of MQTT::Protocol::Subscribe::TopicFilter, 1u16)
      expect_nothing_written(version, packet)
    end

    it "raises before writing a QoS 1 PUBLISH without a packet id (#{version})" do
      expect_nothing_written(version, MQTT::Protocol::Publish.new("t", "x".to_slice, qos: 1u8))
    end

    it "raises before writing a PUBLISH too large to frame (#{version})" do
      # Never read: `to_io` must raise on its size before the payload.
      size = MQTT::MAX_PAYLOAD_SIZE.to_i
      payload = Bytes.new(Pointer(UInt8).malloc(1), size, read_only: true)
      expect_nothing_written(version, MQTT::Protocol::Publish.new("t", payload))
    end
  end

  it "still builds a QoS 1 PUBLISH without a packet id, for use off the wire" do
    MQTT::Protocol::Publish.new("t", "x".to_slice, qos: 1u8).packet_id.should be_nil
  end

  it "raises PacketEncode, not OverflowError, from write_int out of range" do
    mio = IO::Memory.new
    expect_raises(MQTT::Protocol::Error::PacketEncode) do
      MQTT::Protocol::IO.v3(mio).write_int(UInt16::MAX.to_i + 1)
    end
    mio.size.should eq 0
  end

  it "raises before writing a fixed header with a remaining length out of range" do
    mio = IO::Memory.new
    expect_raises(MQTT::Protocol::Error::PacketEncode) do
      MQTT::Protocol::IO.v3(mio).write_fixed_header(0x30u8, MQTT::MAX_PAYLOAD_SIZE + 1)
    end
    mio.size.should eq 0
  end
end

describe "a field too long for its two byte length prefix" do
  it "is rejected when building a CONNECT" do
    expect_raises(ArgumentError, /client_id/) { MQTT::Protocol::Connect.new(too_long) }
    expect_raises(ArgumentError, /username/) { MQTT::Protocol::Connect.new("c", username: too_long) }
    expect_raises(ArgumentError, /password/) do
      MQTT::Protocol::Connect.new("c", username: "u", password: too_long.to_slice)
    end
  end

  it "is rejected when building a Will" do
    expect_raises(ArgumentError, /will topic/) { MQTT::Protocol::Will.new(too_long, "x".to_slice) }
    expect_raises(ArgumentError, /will payload/) { MQTT::Protocol::Will.new("t", too_long.to_slice) }
  end

  it "is rejected when building an UNSUBSCRIBE" do
    expect_raises(ArgumentError, /topic filter/) { MQTT::Protocol::Unsubscribe.new([too_long], 1u16) }
  end

  it "is rejected by string, binary and user property setters" do
    expect_raises(ArgumentError, /content_type/) { MQTT::Protocol::PublishProperties.new(content_type: too_long) }
    expect_raises(ArgumentError, /correlation_data/) do
      MQTT::Protocol::PublishProperties.new(correlation_data: too_long.to_slice)
    end
    expect_raises(ArgumentError, /user_properties key/) do
      MQTT::Protocol::PublishProperties.new(user_properties: [{too_long, "v"}])
    end
    expect_raises(ArgumentError, /user_properties value/) do
      MQTT::Protocol::DisconnectProperties.new(user_properties: [{"k", too_long}])
    end
  end

  it "is accepted at exactly the limit and round trips" do
    client_id = "a" * MQTT::Protocol::IO::MAX_FIELD_BYTESIZE
    packet = MQTT::Protocol::Connect.new(client_id)
    mio = IO::Memory.new
    MQTT::Protocol::IO.v5(mio).write_packet(packet)
    mio.rewind
    MQTT::Protocol::IO.new(mio).read_connect.client_id.should eq client_id
  end
end
