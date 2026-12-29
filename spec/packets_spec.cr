require "./spec_helper"

# The `: T` restriction checks that `T.from_io` returns a `T`, not a `Packet`.
private def write_and_read(packet : T, version = MQTT::Protocol::Version::V3_1_1) : T forall T
  mio = IO::Memory.new
  packet.to_io(MQTT::Protocol::IO.for(version, mio))
  mio.rewind
  T.from_io(MQTT::Protocol::IO.for(version, mio)).tap { mio.pos.should eq mio.size }
end

describe MQTT::Protocol::Packet do
  describe "#from_io" do
    it "should raise error on invalid type" do
      mio = IO::Memory.new
      mio.write_byte 0x00u8 # type 0 is reserved/forbidden (15 is now AUTH)
      mio.write_byte 0u8
      mio.rewind

      io = MQTT::Protocol::IO.v3(mio)

      expect_raises(MQTT::Protocol::Error::PacketDecode, /invalid packet type/) do
        MQTT::Protocol::Packet.from_io(io)
      end
    end

    describe "on a packet type" do
      it "reads a Connect" do
        will = MQTT::Protocol::Will.new("will", "bye".to_slice, qos: 1u8)
        packet = MQTT::Protocol::Connect.new("client", username: "user", password: "pass".to_slice, will: will,
          version: MQTT::Protocol::Version::V3_1_1)
        write_and_read(packet).should eq packet
      end

      it "reads a Connack" do
        # A v3 CONNACK decodes with the v5 properties a v3 server implies.
        packet = MQTT::Protocol::Connack.new(true, MQTT::Protocol::Connack::ReasonCode::Success,
          MQTT::Protocol::ConnackProperties.v3_equivalent)
        write_and_read(packet).should eq packet
      end

      it "reads a Publish" do
        packet = MQTT::Protocol::Publish.new("a/b", "hello".to_slice, packet_id: 1u16, qos: 1u8, retain: true)
        write_and_read(packet).should eq packet
      end

      it "reads a PubAck" do
        packet = MQTT::Protocol::PubAck.new(1u16)
        write_and_read(packet).should eq packet
      end

      it "reads a PubRec" do
        packet = MQTT::Protocol::PubRec.new(1u16)
        write_and_read(packet).should eq packet
      end

      it "reads a PubRel" do
        packet = MQTT::Protocol::PubRel.new(1u16)
        write_and_read(packet).should eq packet
      end

      it "reads a PubComp" do
        packet = MQTT::Protocol::PubComp.new(1u16)
        write_and_read(packet).should eq packet
      end

      it "reads a Subscribe" do
        topic_filter = MQTT::Protocol::Subscribe::TopicFilter.new("a/+", 1u8)
        packet = MQTT::Protocol::Subscribe.new([topic_filter], 1u16)
        write_and_read(packet).should eq packet
      end

      it "reads a SubAck" do
        packet = MQTT::Protocol::SubAck.new([MQTT::Protocol::SubAck::ReasonCode::GrantedQos1], 1u16)
        write_and_read(packet).should eq packet
      end

      it "reads an Unsubscribe" do
        packet = MQTT::Protocol::Unsubscribe.new(["a/+"], 1u16)
        write_and_read(packet).should eq packet
      end

      it "reads an UnsubAck" do
        packet = MQTT::Protocol::UnsubAck.new([] of MQTT::Protocol::UnsubAck::ReasonCode, 1u16)
        write_and_read(packet).should eq packet
      end

      it "reads a PingReq" do
        packet = MQTT::Protocol::PingReq.new
        write_and_read(packet).should eq packet
      end

      it "reads a PingResp" do
        packet = MQTT::Protocol::PingResp.new
        write_and_read(packet).should eq packet
      end

      it "reads a Disconnect" do
        packet = MQTT::Protocol::Disconnect.new
        write_and_read(packet).should eq packet
      end

      it "raises before reading remaining length if the type is wrong" do
        mio = IO::Memory.new
        MQTT::Protocol::PubAck.new(123u16).to_io(MQTT::Protocol::IO.v3(mio))
        mio.rewind

        expect_raises(MQTT::Protocol::Error::PacketDecode, "invalid packet type 4, expected 5") do
          MQTT::Protocol::PubRec.from_io(MQTT::Protocol::IO.v3(mio))
        end
        mio.pos.should eq 1
      end

      it "reads an Auth on a v5 IO" do
        packet = MQTT::Protocol::Auth.new
        write_and_read(packet, MQTT::Protocol::Version::V5).should eq packet
      end

      it "lets the IO's framing reject the type before the body" do
        mio = IO::Memory.new
        MQTT::Protocol::Auth.new.to_io(MQTT::Protocol::IO.v5(mio))
        mio.rewind

        expect_raises(MQTT::Protocol::Error::PacketDecode, "invalid packet type 15") do
          MQTT::Protocol::Auth.from_io(MQTT::Protocol::IO.v3(mio))
        end
        mio.pos.should eq 1
      end

      it "reads only a CONNECT before the version is known" do
        mio = IO::Memory.new
        MQTT::Protocol::PubAck.new(123u16).to_io(MQTT::Protocol::IO.v3(mio))
        mio.rewind

        expect_raises(MQTT::Protocol::Error::PacketDecode, "first packet must be CONNECT") do
          MQTT::Protocol::PubAck.from_io(MQTT::Protocol::IO.new(mio))
        end
        mio.pos.should eq 1
      end

      it "validates flags" do
        mio = IO::Memory.new
        io = MQTT::Protocol::IO.v3(mio)
        io.write_byte(6u8 << 4) # PubRel without its 0b0010 flags
        io.write_remaining_length 2
        io.write_int 123u16
        mio.rewind

        expect_raises(MQTT::Protocol::Error::InvalidFlags) do
          MQTT::Protocol::PubRel.from_io(io)
        end
      end
    end

    describe "Connect" do
      describe "#inspect and #to_s" do
        connect = MQTT::Protocol::Connect.new("client", keep_alive: 60u16, username: "user", password: "s3cret".to_slice)

        it "masks the password" do
          {connect.inspect, connect.to_s, "#{connect}"}.each do |str|
            str.should contain %(@username="user")
            str.should contain "@password=[FILTERED]"
            str.should_not contain "s3cret".to_slice.inspect
          end
        end

        it "prints a missing password as nil" do
          no_pwd = MQTT::Protocol::Connect.new("client", username: "user")
          no_pwd.inspect.should contain "@password=nil"
        end

        it "prints the other fields like Struct#inspect" do
          connect.inspect.should eq %(MQTT::Protocol::Connect(@client_id="client", @clean_start=true, @keep_alive=60, @username="user", @password=[FILTERED], @will=nil, @version=MQTT::Protocol::Version::V5, @properties=#{connect.properties.inspect}))
        end
      end

      it "validates flags" do
        mio = IO::Memory.new
        io = MQTT::Protocol::IO.v3(mio)
        io.write_byte 0b00010100u8 # connect
        io.write_remaining_length 10u8
        mio.rewind

        expect_raises(MQTT::Protocol::Error::InvalidFlags) do
          MQTT::Protocol::IO.v3(mio).read_packet
        end
      end

      describe "#from_io" do
        it "validates protocol name" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00010000u8 # connect
          io.write_remaining_length 16u8
          io.write_string "FOOO"
          io.write_byte 4u8  # protocol = 4 (3.1.1)
          io.write_byte 0u8  # connect flags
          io.write_int 60u16 # keepalive
          io.write_string "" # empty client_id
          mio.rewind

          expect_raises(MQTT::Protocol::Error::UnacceptableProtocolVersion, /invalid protocol/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "validates protocol name length" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00010000u8 # connect
          io.write_remaining_length 18u8
          io.write_string "too long"
          io.write_byte 4u8  # protocol = 4 (3.1.1)
          io.write_byte 0u8  # connect flags
          io.write_int 60u16 # keepalive
          io.write_string "" # empty client_id
          mio.rewind

          expect_raises(MQTT::Protocol::Error::UnacceptableProtocolVersion, /invalid protocol/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "validates protocol version" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00010000u8 # connect
          io.write_remaining_length 10u8
          io.write_string "MQTT"
          io.write_byte 6u8 # unsupported protocol level (4 = 3.1.1, 5 = 5.0)
          mio.rewind

          expect_raises(MQTT::Protocol::Error::UnacceptableProtocolVersion) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "client_id is parsed" do
          client_id = "foobar"

          # protocol name "MQTT"(2-byte len + 4) + protocol(1) + flags(1) +
          # keepalive(2) + client-id 2-byte len prefix(2) = 12, plus the id bytes
          remaining_length = client_id.bytesize + 12

          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00010000u8 # connect
          io.write_remaining_length remaining_length.to_u8
          io.write_string "MQTT"
          io.write_byte 4u8  # protocol = 4 (3.1.1)
          io.write_byte 0u8  # Connect flags
          io.write_int 60u16 # keepalive = 60
          io.write_string client_id
          mio.rewind

          connect = MQTT::Protocol::IO.v3(mio).read_packet

          connect = connect.should be_a MQTT::Protocol::Connect
          connect.client_id.should eq "foobar"
          connect.keep_alive.should eq 60
        end

        it "validates the connect flags based on will [MQTT-3.1.2-11 v3.1.1]" do
          remaining_length = 10

          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00010000u8 # connect
          io.write_remaining_length remaining_length.to_u8
          io.write_string "MQTT"
          io.write_byte 4u8          # protocol = 4 (3.1.1)
          io.write_byte 0b00101000u8 # Connect flags
          io.write_int 60u16         # keepalive = 60
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "validates that the password flag is not set when username flag is no set [MQTT-3.1.2-22 v3.1.1]" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00010000u8 # connect
          io.write_remaining_length 10u8
          io.write_string "MQTT"
          io.write_byte 4u8          # protocol = 4 (3.1.1)
          io.write_byte 0b01000000u8 # Connect flags
          io.write_int 60u16         # keepalive = 60
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "validates that clean_session is false when empty client_id" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00010000u8 # connect
          # protocol name "MQTT"(2-byte len + 4) + protocol(1) + flags(1) +
          # keepalive(2) + empty client-id 2-byte len prefix(2) = 12
          io.write_remaining_length 12u8
          io.write_string "MQTT"
          io.write_byte 4u8          # protocol = 4 (3.1.1)
          io.write_byte 0b00000000u8 # Connect flags
          io.write_int 60u16         # keepalive = 60
          io.write_string ""
          mio.rewind
          expect_raises(MQTT::Protocol::Error::IdentifierRejected) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        will = MQTT::Protocol::Will.new(topic: "w", payload: Bytes.empty, qos: 1u8, retain: true)

        [MQTT::Protocol::Version::V3_1, MQTT::Protocol::Version::V3_1_1, MQTT::Protocol::Version::V5].each do |version|
          connect = MQTT::Protocol::Connect.new("client", keep_alive: 60u16, username: "user",
            password: "pass".to_slice, will: will, version: version)

          it "reads only the packet for #{version}" do
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.new(mio)
            connect.to_io(io)
            MQTT::Protocol::PingReq.new.to_io(io)
            mio.rewind

            io = MQTT::Protocol::IO.new(mio)
            io.read_packet.should eq connect
            io.read_packet.should be_a MQTT::Protocol::PingReq
          end

          it "raises if there are bytes left after the payload for #{version}" do
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.new(mio)
            connect.to_io(io)
            MQTT::Protocol::PingReq.new.to_io(io)
            mio.to_slice[1] += 2
            mio.rewind

            expect_raises(MQTT::Protocol::Error::PacketDecode, "trailing bytes") do
              MQTT::Protocol::IO.new(mio).read_packet
            end
          end

          it "raises if the remaining length is too short for the fields for #{version}" do
            mio = IO::Memory.new
            connect.to_io(MQTT::Protocol::IO.new(mio))
            declared = mio.to_slice[1]

            # In the password, in the client id and in the protocol name
            {declared - 1, 15u8, 3u8}.each do |remaining_length|
              mio.to_slice[1] = remaining_length
              mio.rewind

              expect_raises(MQTT::Protocol::Error::PacketDecode, "left in packet") do
                MQTT::Protocol::IO.new(mio).read_packet
              end
            end
          end

          it "raises if the connection closes in the middle of the packet for #{version}" do
            mio = IO::Memory.new
            connect.to_io(MQTT::Protocol::IO.new(mio))

            expect_raises(MQTT::Protocol::Error::PacketDecode, "truncated packet") do
              MQTT::Protocol::IO.new(IO::Memory.new(mio.to_slice[0, 20])).read_packet
            end
          end
        end

        it "keeps the byte format of the io" do
          packet = MQTT::Protocol::Connect.new("client", keep_alive: 60u16)
          mio = IO::Memory.new
          packet.to_io(MQTT::Protocol::IO.new(mio, byte_format: IO::ByteFormat::LittleEndian))
          mio.rewind

          MQTT::Protocol::IO.new(mio, byte_format: IO::ByteFormat::LittleEndian).read_packet.should eq packet
        end

        it "reads a client id of 65535 bytes" do
          packet = MQTT::Protocol::Connect.new("a" * 65535)
          mio = IO::Memory.new
          packet.to_io(MQTT::Protocol::IO.new(mio))
          mio.rewind

          MQTT::Protocol::IO.new(mio).read_packet.should eq packet
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          client_id = "client-foo"
          clean_session = false
          keepalive = 60u16
          username = "aaaaaaaa"
          password = "bbbbbbbb".to_slice
          wtopic = "wtopic"

          connect = MQTT::Protocol::Connect.new(
            client_id: client_id,
            clean_start: clean_session,
            keep_alive: keepalive,
            username: username,
            password: password,
            will: MQTT::Protocol::Will.new(wtopic, "will payload".to_slice, qos: 1u8),
            version: MQTT::Protocol::Version::V3_1_1,
          )

          connect.to_io(io)
          mio.rewind

          connect = MQTT::Protocol::Packet.from_io(io)
          connect = connect.should be_a MQTT::Protocol::Connect
          connect.username.should eq username
          connect.password.should eq password
          will = connect.will.should_not be_nil
          will.topic.should eq wtopic
        end

        it "supports MQTT 3.1 protocol" do
          # Test MQTT 3.1 protocol by directly writing a Connect packet with version 0x03
          # and verifying it's read back correctly
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          # Write packet header
          io.write_byte(0b00010000u8) # Connect packet

          # Build the packet content in a separate IO to calculate length
          content = IO::Memory.new
          content_io = MQTT::Protocol::IO.v3(content)
          content_io.write_string("MQIsdp")
          content_io.write_byte(0x03u8)            # MQTT 3.1 version
          content_io.write_byte(0b00000010u8)      # Connect flags - clean session
          content_io.write_int(30u16)              # Keepalive
          content_io.write_string("mqtt31-client") # Client ID

          # Write the remaining length and content
          io.write_remaining_length(content.size)
          io.write_bytes_raw(content.to_slice)

          # Rewind to read
          mio.rewind

          # Read back and verify
          packet = MQTT::Protocol::Packet.from_io(MQTT::Protocol::IO.new(mio))
          packet.should be_a MQTT::Protocol::Connect

          # Reset and read again to verify protocol name and version
          mio.rewind
          _header_byte = mio.read_byte      # Skip type/flags
          _remaining_length = mio.read_byte # Skip remaining length

          # Read protocol name
          protocol_len = mio.read_bytes(UInt16, IO::ByteFormat::NetworkEndian)
          protocol_name_bytes = Bytes.new(protocol_len)
          mio.read_fully(protocol_name_bytes)
          protocol_name = String.new(protocol_name_bytes)
          protocol_name.should eq "MQIsdp"

          # Read protocol version
          protocol_version = mio.read_byte
          protocol_version.should eq 0x03
        end
      end
    end

    describe "Will" do
      describe "#initialize" do
        it "does not support wildcard topics" do
          expect_raises(ArgumentError) do
            MQTT::Protocol::Will.new("topic/#", "body".to_slice, qos: 1)
          end
        end
      end

      describe "#from_io" do
        # CONNECT, Clean Start, will flag, client id "c", empty will topic, payload "m"
        {
          "v3" => "101200044d5154540406003c000163000000016d",
          "v5" => "101400044d5154540506003c0000016300000000016d",
        }.each do |version, hex|
          it "rejects an empty topic in #{version} [MQTT-4.7.3-1]" do
            expect_raises(MQTT::Protocol::Error::PacketDecode, "Topic cannot be empty") do
              MQTT::Protocol::IO.new(IO::Memory.new(hex.hexbytes)).read_connect
            end
          end
        end

        it "rejects a wildcard topic before reading the payload" do
          mio = IO::Memory.new
          w = MQTT::Protocol::IO.v3(mio)
          w.write_byte 0b00010000u8 # CONNECT
          # MQTT(2+4) + level(1) + flags(1) + keepalive(2) + client id(2+1)
          # + will topic(2+3) + will payload(2+3) = 23
          w.write_remaining_length 23
          w.write_string "MQTT"
          w.write_byte 0x04u8
          w.write_byte 0b00000110u8 # will, clean session
          w.write_int 30u16
          w.write_string "c"
          w.write_string "a/#"
          w.write_string "bye"
          mio.rewind

          expect_raises(MQTT::Protocol::Error::PacketDecode, /wildcard/) do
            MQTT::Protocol::IO.new(mio).read_connect
          end
          # Fixed header (2) + body up to the end of the will topic (18).
          mio.pos.should eq 20
        end
      end
    end

    describe "Connack" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00100000u8  # connack
          io.write_remaining_length 2 # always 2
          io.write_byte 0b00000001u8  # connack flags, session present=1
          io.write_byte 0u8           # return code, 0 = Accepted
          mio.rewind

          connect = MQTT::Protocol::IO.v3(mio).read_packet

          connect = connect.should be_a MQTT::Protocol::Connack
          connect.session_present?.should be_true
          connect.reason_code.should eq MQTT::Protocol::Connack::ReasonCode::Success
        end

        it "validates flags" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00100100u8  # connack
          io.write_remaining_length 2 # always 2
          mio.rewind

          expect_raises(MQTT::Protocol::Error::InvalidFlags) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "validates connack flags" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b00100000u8  # connack
          io.write_remaining_length 2 # always 2
          io.write_byte 0b00100001u8  # connack flags, session present=1
          io.write_byte 0u8           # return code, 0 = Accepted
          mio.rewind

          expect_raises(MQTT::Protocol::Error::InvalidConnackFlags) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "rejects session present with an error code [MQTT-3.2.2-6]" do
          v3 = MQTT::Protocol::IO.v3(IO::Memory.new(Bytes[0x20, 0x02, 0x01, 0x05]))
          v5 = MQTT::Protocol::IO.v5(IO::Memory.new(Bytes[0x20, 0x03, 0x01, 0x87, 0x00]))
          {v3, v5}.each do |io|
            ex = expect_raises(MQTT::Protocol::Error::ProtocolError, "session present") { io.read_packet }
            ex.reason_code.should eq 0x82u8
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          connack = MQTT::Protocol::Connack.new(false, MQTT::Protocol::Connack::ReasonCode::Success)
          connack.to_io(io)

          mio.rewind

          connack = MQTT::Protocol::Packet.from_io(io)
          connack = connack.should be_a MQTT::Protocol::Connack
          connack.reason_code.should eq MQTT::Protocol::Connack::ReasonCode::Success
          connack.session_present?.should be_false
        end
      end
    end

    describe "Publish" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          topic = "a/b/c"
          payload = "foobar and barfoo".to_slice
          remaining_length = topic.bytesize + payload.size + 2 # 2 = sizeof topic len

          io.write_byte 0b00110000u8
          io.write_remaining_length remaining_length
          io.write_string topic
          io.write_bytes_raw payload

          mio.rewind

          publish = MQTT::Protocol::Packet.from_io(io)

          publish = publish.should be_a MQTT::Protocol::Publish
          publish.topic.should eq topic
          publish.payload.should eq payload
        end

        it "raises error if dup is set for QoS 0 messages" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          topic = "a/b/c"
          payload = "foobar and barfoo".to_slice
          remaining_length = topic.bytesize + payload.size + 2 # 2 = sizeof topic len

          io.write_byte 0b00111000u8
          io.write_remaining_length remaining_length
          io.write_string topic
          io.write_bytes_raw payload

          mio.rewind

          expect_raises(MQTT::Protocol::Error::PacketDecode) do
            MQTT::Protocol::Packet.from_io(io)
          end
        end

        it "raises PacketDecode if topic contains wildcard" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          topic = "a/+/c"
          payload = "foobar and barfoo".to_slice
          remaining_length = topic.bytesize + payload.size + 2 # 2 = sizeof topic len

          io.write_byte 0b00111000u8
          io.write_remaining_length remaining_length
          io.write_string topic
          io.write_bytes_raw payload

          mio.rewind

          expect_raises(MQTT::Protocol::Error::PacketDecode) do
            MQTT::Protocol::Packet.from_io(io)
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          topic = "a/b/c"
          payload = "foobar and barfoo".to_slice
          packet_id = 100u16
          publish = MQTT::Protocol::Publish.new(topic, payload, qos: 1, packet_id: packet_id)
          publish.to_io(io)

          mio.rewind

          publish = MQTT::Protocol::Packet.from_io(io)
          publish = publish.should be_a MQTT::Protocol::Publish

          publish.topic.should eq topic
          publish.payload.should eq payload
          publish.packet_id.should eq packet_id
        end

        it "raises error if dup is set for QoS 0 messages" do
          topic = "a/b/c"
          payload = "foobar and barfoo".to_slice
          packet_id = 100u16
          expect_raises(ArgumentError) do
            MQTT::Protocol::Publish.new(topic, payload, dup: true, packet_id: packet_id)
          end
        end

        it "does not raise error when dup is unset for QoS 0 messages" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          topic = "a/b/c"
          payload = "foobar and barfoo".to_slice
          packet_id = 100u16
          publish = MQTT::Protocol::Publish.new(topic, payload, packet_id: packet_id)
          publish.to_io(io)
          mio.rewind

          publish = MQTT::Protocol::Packet.from_io(io)
          publish = publish.should be_a MQTT::Protocol::Publish

          publish.topic.should eq topic
          publish.payload.should eq payload
          publish.dup?.should be_false
        end
      end

      describe "#initialize" do
        it "raises an error if QoS is 3" do
          topic = "a/b/c"
          payload = "foobar and barfoo".to_slice
          packet_id = 100u16
          expect_raises(ArgumentError) do
            MQTT::Protocol::Publish.new(topic, payload, qos: 3, packet_id: packet_id)
          end
        end

        describe "with wildcard in topic" do
          it "should raise ArguementError" do
            topic = "a/#"
            payload = "foobar and barfoo".to_slice
            packet_id = 100u16

            expect_raises(ArgumentError) do
              MQTT::Protocol::Publish.new(topic, payload, qos: 1, packet_id: packet_id)
            end

            topic = "a/+/c"
            expect_raises(ArgumentError) do
              MQTT::Protocol::Publish.new(topic, payload, qos: 1, packet_id: packet_id)
            end
          end
        end
      end
    end

    describe "PubAck" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123
          io.write_byte(4u8 << 4)
          io.write_remaining_length 2
          io.write_int packet_id
          mio.rewind

          puback = MQTT::Protocol::IO.v3(mio).read_packet
          puback = puback.should be_a MQTT::Protocol::PubAck
          puback.packet_id.should eq packet_id
        end
      end
      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123u16
          puback = MQTT::Protocol::PubAck.new(packet_id)
          puback.to_io(io)
          mio.rewind

          puback = MQTT::Protocol::Packet.from_io(io)
          puback = puback.should be_a MQTT::Protocol::PubAck
          puback.packet_id.should eq packet_id
        end
      end
    end

    describe "PubRec" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123
          io.write_byte(5u8 << 4)
          io.write_remaining_length 2
          io.write_int packet_id
          mio.rewind

          pubrec = MQTT::Protocol::IO.v3(mio).read_packet
          pubrec = pubrec.should be_a MQTT::Protocol::PubRec
          pubrec.packet_id.should eq packet_id
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123u16
          pubrec = MQTT::Protocol::PubRec.new(packet_id)
          pubrec.to_io(io)
          mio.rewind

          pubrec = MQTT::Protocol::Packet.from_io(io)
          pubrec = pubrec.should be_a MQTT::Protocol::PubRec
          pubrec.packet_id.should eq packet_id
        end
      end
    end

    describe "PubRel" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123
          io.write_byte (6u8 << 4) | 2u8
          io.write_remaining_length 2
          io.write_int packet_id
          mio.rewind

          pubrel = MQTT::Protocol::IO.v3(mio).read_packet
          pubrel = pubrel.should be_a MQTT::Protocol::PubRel
          pubrel.packet_id.should eq packet_id
        end
      end
      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123u16
          pubrel = MQTT::Protocol::PubRel.new(packet_id)
          pubrel.to_io(io)
          mio.rewind

          pubrel = MQTT::Protocol::Packet.from_io(io)
          pubrel = pubrel.should be_a MQTT::Protocol::PubRel
          pubrel.packet_id.should eq packet_id
        end
      end
    end

    describe "PubComp" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123
          io.write_byte(7u8 << 4) # PUBCOMP reserved flags are 0b0000
          io.write_remaining_length 2
          io.write_int packet_id
          mio.rewind

          pubcomp = MQTT::Protocol::IO.v3(mio).read_packet
          pubcomp = pubcomp.should be_a MQTT::Protocol::PubComp
          pubcomp.packet_id.should eq packet_id
        end

        # This library wrote PUBCOMP with these flags up to v0.3.1
        {PUBACK: 0x42u8, PUBREC: 0x52u8, PUBCOMP: 0x72u8}.each do |name, first_byte|
          it "rejects a #{name} with flags 0b0010 [MQTT-2.1.3-1]" do
            bytes = Bytes[first_byte, 0x02, 0x00, 0x7b]
            {MQTT::Protocol::IO.v3(IO::Memory.new(bytes)), MQTT::Protocol::IO.v5(IO::Memory.new(bytes))}.each do |io|
              expect_raises(MQTT::Protocol::Error::InvalidFlags) { io.read_packet }
            end
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          packet_id = 123u16
          pubcomp = MQTT::Protocol::PubComp.new(packet_id)
          pubcomp.to_io(io)
          mio.rewind

          pubcomp = MQTT::Protocol::Packet.from_io(io)
          pubcomp = pubcomp.should be_a MQTT::Protocol::PubComp
          pubcomp.packet_id.should eq packet_id
        end

        it "writes the reserved flags as 0 [MQTT-2.1.3-1]" do
          mio = IO::Memory.new
          MQTT::Protocol::PubComp.new(123u16).to_io(MQTT::Protocol::IO.v3(mio))
          mio.rewind
          # 0x70, not 0x72: only PUBREL, SUBSCRIBE and UNSUBSCRIBE carry 0b0010.
          mio.to_slice[0].should eq 0x70u8
        end
      end
    end
    describe "Subscribe" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10000010u8 # Subscribe
          # 2 for variable header, 2 for Int32, topic size and qos
          io.write_remaining_length 2 + 2 + "MyTopicFilter".bytesize + 1
          io.write_int(55u16)
          io.write_string("MyTopicFilter")
          io.write_byte(1u8)
          mio.rewind

          subscribe = MQTT::Protocol::IO.v3(mio).read_packet
          subscribe = subscribe.should be_a MQTT::Protocol::Subscribe
          subscribe.packet_id.should eq 55u16
          subscribe.topic_filters.first.topic.should eq "MyTopicFilter"
          subscribe.topic_filters.first.qos.should eq 1u8
        end

        it "raises if flags are not set" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10000000u8 # Subscribe
          io.write_remaining_length 2
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /invalid flags/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if length is less than or eq to 2" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10000010u8 # Subscribe
          io.write_remaining_length 2
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /protocol violation/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if QoS is > 2" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10000010u8 # Subscribe
          # 2 for variable header, 2 for Int32, topic size and qos
          io.write_remaining_length 2 + 2 + "MyTopicFilter".bytesize + 1
          io.write_int(55u16)
          io.write_string("MyTopicFilter")
          io.write_byte(3u8)
          mio.rewind

          expect_raises(MQTT::Protocol::Error::PacketDecode) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        describe "with multi-level wildcard" do
          it "should not support '#' not in the end" do
            topic = "a/#/b"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind

            expect_raises(MQTT::Protocol::Error::PacketDecode) do
              MQTT::Protocol::IO.v3(mio).read_packet
            end
          end

          it "should support '#' in the end" do
            topic = "a/#"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind
            subscribe = MQTT::Protocol::IO.v3(mio).read_packet
            subscribe = subscribe.should be_a MQTT::Protocol::Subscribe
            subscribe.topic_filters.first.topic.should eq topic
          end

          it "should not support '#' on a combined topic level" do
            topic = "a/as#"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind
            expect_raises(MQTT::Protocol::Error::PacketDecode) do
              MQTT::Protocol::IO.v3(mio).read_packet
            end
          end

          it "should support only '#'" do
            topic = "#"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind
            subscribe = MQTT::Protocol::IO.v3(mio).read_packet
            subscribe = subscribe.should be_a MQTT::Protocol::Subscribe
            subscribe.topic_filters.first.topic.should eq topic
          end

          it "should not support multiple '#'" do
            topic = "a/#/s/#"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind
            expect_raises(MQTT::Protocol::Error::PacketDecode) do
              MQTT::Protocol::IO.v3(mio).read_packet
            end
          end
        end

        describe "with single-level wildcard" do
          it "should support '+' not in the end" do
            topic = "a/+/b"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind

            subscribe = MQTT::Protocol::IO.v3(mio).read_packet
            subscribe = subscribe.should be_a MQTT::Protocol::Subscribe
            subscribe.topic_filters.first.topic.should eq topic
          end

          it "should not support '+' unless covers entire topic level" do
            topic = "a/a+/b"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind

            expect_raises(MQTT::Protocol::Error::PacketDecode) do
              MQTT::Protocol::IO.v3(mio).read_packet
            end
          end

          it "should support '+' in first level" do
            topic = "+/a/b"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind

            subscribe = MQTT::Protocol::IO.v3(mio).read_packet
            subscribe = subscribe.should be_a MQTT::Protocol::Subscribe
            subscribe.topic_filters.first.topic.should eq topic
          end

          it "should support '+' in last level" do
            topic = "a/b/+"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind

            subscribe = MQTT::Protocol::IO.v3(mio).read_packet
            subscribe = subscribe.should be_a MQTT::Protocol::Subscribe
            subscribe.topic_filters.first.topic.should eq topic
          end

          it "should not support a/+b/c+/#" do
            topic = "a/+b/c+/#"
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            io.write_byte 0b10000010u8 # Subscribe
            # 2 for variable header, 2 for Int32, topic size and qos
            io.write_remaining_length 2 + 2 + topic.bytesize + 1
            io.write_int(55u16)
            io.write_string(topic)
            io.write_byte(1u8)
            mio.rewind

            expect_raises(MQTT::Protocol::Error::PacketDecode) do
              MQTT::Protocol::IO.v3(mio).read_packet
            end
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          topic_filters = [MQTT::Protocol::Subscribe::TopicFilter.new("My/topic/filter", 0),
                           MQTT::Protocol::Subscribe::TopicFilter.new("My/topic/filter1", 1),
                           MQTT::Protocol::Subscribe::TopicFilter.new("My/topic/filter2", 2)]
          subscribe = MQTT::Protocol::Subscribe.new(topic_filters, 65u16)
          subscribe.to_io(io)

          mio.rewind

          subscribe_packet = MQTT::Protocol::Packet.from_io(io)
          subscribe_packet = subscribe_packet.should be_a MQTT::Protocol::Subscribe
          subscribe_packet.packet_id.should eq 65u16
          subscribe_packet.topic_filters.each_with_index do |topic_filter, index|
            topic_filter.should eq topic_filters[index]
          end
        end

        it "should not allow empty TopicFilters" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          topic_filters = [] of MQTT::Protocol::Subscribe::TopicFilter
          subscribe = MQTT::Protocol::Subscribe.new(topic_filters, 65u16)
          expect_raises(MQTT::Protocol::Error::PacketEncode) do
            subscribe.to_io(io)
          end
        end
      end
    end

    describe "SubAck" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10010000u8      # SubAck
          io.write_remaining_length 2 + 4 # 2 for variable header, 1 for each 4 UInt8
          io.write_int(50u16)
          io.write_byte(0u8)
          io.write_byte(1u8)
          io.write_byte(2u8)
          io.write_byte(128u8)
          mio.rewind

          suback = MQTT::Protocol::IO.v3(mio).read_packet
          suback = suback.should be_a MQTT::Protocol::SubAck
          suback.packet_id.should eq 50u16
          suback.reason_codes[0].should eq MQTT::Protocol::SubAck::ReasonCode::GrantedQos0
          suback.reason_codes[1].should eq MQTT::Protocol::SubAck::ReasonCode::GrantedQos1
          suback.reason_codes[2].should eq MQTT::Protocol::SubAck::ReasonCode::GrantedQos2
          suback.reason_codes[3].should eq MQTT::Protocol::SubAck::ReasonCode::UnspecifiedError
        end

        it "is has invalid return Code" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10010000u8      # SubAck
          io.write_remaining_length 2 + 1 # 2 for variable header, 1 for each 4 UInt8
          io.write_int(50u16)
          io.write_byte(5u8)
          mio.rewind

          expect_raises(MQTT::Protocol::Error::PacketDecode, /invalid suback return code 5/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if flags are set" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10010001u8 # SubAck
          io.write_remaining_length 2
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /invalid flags/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if length is less than or eq to 2" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10010000u8 # SubAck
          io.write_remaining_length 2
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /protocol violation/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          reason_codes = [MQTT::Protocol::SubAck::ReasonCode::GrantedQos0,
                          MQTT::Protocol::SubAck::ReasonCode::GrantedQos1,
                          MQTT::Protocol::SubAck::ReasonCode::GrantedQos2,
                          MQTT::Protocol::SubAck::ReasonCode::UnspecifiedError]
          suback = MQTT::Protocol::SubAck.new(reason_codes, 65u16)
          suback.to_io(io)

          mio.rewind

          suback = MQTT::Protocol::Packet.from_io(io)
          suback = suback.should be_a MQTT::Protocol::SubAck
          suback.packet_id.should eq 65u16
          suback.reason_codes.each_with_index do |reason_code, index|
            reason_code.should eq reason_codes[index]
          end
        end
      end
    end

    describe "Unsubscribe" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10100010u8                           # Unsubscribe
          io.write_remaining_length 2 + 2 + "MyTopic".bytesize # 2 for variable header, 2 for Int32
          io.write_int(50u16)
          io.write_string("MyTopic")
          mio.rewind

          unsubscribe = MQTT::Protocol::IO.v3(mio).read_packet
          unsubscribe = unsubscribe.should be_a MQTT::Protocol::Unsubscribe
          unsubscribe.packet_id.should eq 50u16
          unsubscribe.topic_filters.first.should eq "MyTopic"
        end

        it "handles multiple topics" do
          topics = ["MyTopic", "MyTopic2", "MyTopic4", "MyTopic3"]
          length = 0
          topics.each do |topic|
            length += 2 + topic.bytesize
          end
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10100010u8           # Unsubscribe
          io.write_remaining_length 2 + length # 2 for variable header, rest is length
          io.write_int(50u16)
          topics.each do |topic|
            io.write_string(topic)
          end
          mio.rewind

          unsubscribe = MQTT::Protocol::IO.v3(mio).read_packet
          unsubscribe = unsubscribe.should be_a MQTT::Protocol::Unsubscribe
          unsubscribe.packet_id.should eq 50u16
          unsubscribe.topic_filters.size.should eq 4
          unsubscribe.topic_filters.each_with_index do |topic, index|
            topic.should eq topics[index]
          end
        end

        it "raises if flags are not set" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10100000u8 # Unsubscribe
          io.write_remaining_length 2
          mio.rewind
          expect_raises(MQTT::Protocol::Error::InvalidFlags) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if length is larger than 2" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10100010u8 # Unsubscribe
          io.write_remaining_length 2
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /protocol violation/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        {"", "a/#/b", "a+", "a#"}.each do |filter|
          it "raises for the invalid filter #{filter.inspect}" do
            mio = IO::Memory.new
            MQTT::Protocol::Unsubscribe.new([filter, "a/b"], 50u16).to_io(MQTT::Protocol::IO.v3(mio))
            mio.rewind

            expect_raises(MQTT::Protocol::Error::PacketDecode, /TopicFilter|Topic must be/) do
              MQTT::Protocol::IO.v3(mio).read_packet
            end
          end
        end

        # One that is too long by 3 or more reads into the PINGREQ that follows
        {4, 6, 8, 9, 10, 100}.each do |remaining_length|
          it "raises for a remaining length of #{remaining_length} instead of 7" do
            mio = IO::Memory.new
            io = MQTT::Protocol::IO.v3(mio)
            MQTT::Protocol::Unsubscribe.new(["a/b"], 50u16).to_io(io)
            MQTT::Protocol::PingReq.new.to_io(io)
            mio.to_slice[1] = remaining_length.to_u8
            mio.rewind

            expect_raises(MQTT::Protocol::Error::PacketDecode) do
              MQTT::Protocol::IO.v3(mio).read_packet
            end
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          topics = ["abc", "def", "ghij"]
          unsubscribe = MQTT::Protocol::Unsubscribe.new(topics, 65u16)
          unsubscribe.to_io(io)

          mio.rewind

          unsubscribe = MQTT::Protocol::Packet.from_io(io)
          unsubscribe = unsubscribe.should be_a MQTT::Protocol::Unsubscribe
          unsubscribe.packet_id.should eq 65u16
          unsubscribe.topic_filters.each_with_index do |topic, index|
            topic.should eq topics[index]
          end
        end
      end
    end

    describe "UnsubAck" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10110000u8  # UnsubAck
          io.write_remaining_length 2 # always 0
          io.write_int(50u16)
          mio.rewind

          unsuback = MQTT::Protocol::IO.v3(mio).read_packet
          unsuback = unsuback.should be_a MQTT::Protocol::UnsubAck
          unsuback.packet_id.should eq 50u16
        end

        it "raises if flags are set" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10110010u8 # UnsubAck
          io.write_remaining_length 2
          mio.rewind
          expect_raises(MQTT::Protocol::Error::InvalidFlags) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if length is not 2" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10110000u8 # UnsubAck
          io.write_remaining_length 0
          mio.rewind
          # Too short for the packet id: rejected by the packet byte budget.
          expect_raises(MQTT::Protocol::Error::PacketDecode) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if a v3 UNSUBACK carries payload bytes" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b10110000u8 # UnsubAck
          io.write_remaining_length 3
          io.write_int 50u16
          io.write_byte 0x00u8 # v3 UNSUBACK has no payload
          mio.rewind
          # Trailing byte: rejected by the dispatcher's finish_packet.
          expect_raises(MQTT::Protocol::Error::ProtocolError, /trailing/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          unsuback = MQTT::Protocol::UnsubAck.new([MQTT::Protocol::UnsubAck::ReasonCode::Success], 65534u16)
          unsuback.to_io(io)

          mio.rewind

          unsuback = MQTT::Protocol::Packet.from_io(io)
          unsuback = unsuback.should be_a MQTT::Protocol::UnsubAck
          unsuback.packet_id.should eq 65534u16
        end
      end
    end

    describe "PingReq" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11000000u8  # PingReq
          io.write_remaining_length 0 # always 0
          mio.rewind

          pingreq = MQTT::Protocol::IO.v3(mio).read_packet
          pingreq.should be_a MQTT::Protocol::PingReq
        end
        it "raises if flags are set" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11000010u8  # PingReq
          io.write_remaining_length 0 # always 0
          mio.rewind
          expect_raises(MQTT::Protocol::Error::InvalidFlags) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if length is not 0" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11000000u8 # PingReq
          io.write_remaining_length 1
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /invalid length/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          pingreq = MQTT::Protocol::PingReq.new
          pingreq.to_io(io)

          mio.rewind

          pingreq = MQTT::Protocol::Packet.from_io(io)
          pingreq.should be_a MQTT::Protocol::PingReq
        end
      end
    end

    describe "PingResp" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11010000u8  # PingResp
          io.write_remaining_length 0 # always 0
          mio.rewind

          ping_req = MQTT::Protocol::IO.v3(mio).read_packet
          ping_req.should be_a MQTT::Protocol::PingResp
        end
        it "raises if flags are set" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11010010u8  # PingResp
          io.write_remaining_length 0 # always 0
          mio.rewind
          expect_raises(MQTT::Protocol::Error::InvalidFlags) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if length is not 0" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11010000u8 # PingResp
          io.write_remaining_length 1
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /invalid length/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          pingresp = MQTT::Protocol::PingResp.new
          pingresp.to_io(io)

          mio.rewind

          pingresp = MQTT::Protocol::Packet.from_io(io)
          pingresp.should be_a MQTT::Protocol::PingResp
        end
      end
    end

    describe "Disconnect" do
      describe "#from_io" do
        it "is parsed" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11100000u8  # Disconnect
          io.write_remaining_length 0 # always 0
          mio.rewind

          disconnect = MQTT::Protocol::IO.v3(mio).read_packet
          disconnect.should be_a MQTT::Protocol::Disconnect
        end

        it "raises if flags are set" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11100100u8  # Disconnect
          io.write_remaining_length 0 # always 0
          mio.rewind
          expect_raises(MQTT::Protocol::Error::InvalidFlags) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end

        it "raises if length is not 0" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)
          io.write_byte 0b11100000u8 # Disconnect
          io.write_remaining_length 1
          mio.rewind
          expect_raises(MQTT::Protocol::Error::PacketDecode, /invalid length/) do
            MQTT::Protocol::IO.v3(mio).read_packet
          end
        end
      end

      describe "#to_io" do
        it "can write" do
          mio = IO::Memory.new
          io = MQTT::Protocol::IO.v3(mio)

          disconnect = MQTT::Protocol::Disconnect.new
          disconnect.to_io(io)

          mio.rewind

          disconnect = MQTT::Protocol::Packet.from_io(io)
          disconnect.should be_a MQTT::Protocol::Disconnect
        end
      end
    end
  end
end

# 1.4: an unmappable v5 reason on a v3 CONNACK must raise BEFORE any byte
# goes on the wire - a partial fixed header would desync the stream.
describe "v3 CONNACK with unmappable reason" do
  it "raises before writing anything" do
    mio = IO::Memory.new
    io = MQTT::Protocol::IO.v3(mio)
    connack = MQTT::Protocol::Connack.new(false, MQTT::Protocol::Connack::ReasonCode::ServerBusy)
    expect_raises(MQTT::Protocol::Error::PacketEncode, /no v3 return code/) do
      io.write_packet(connack)
    end
    mio.size.should eq 0
  end
end
