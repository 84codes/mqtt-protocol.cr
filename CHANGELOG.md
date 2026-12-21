# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


## [0.4.0] - 2026-12-21

### Added

- `from_io(io)` on each packet type, such as `Connect.from_io(io)`. It reads
  the whole packet, fixed header included. (#22)

### Changed

- `Connect#inspect` and `Connect#to_s` print the password as `[FILTERED]`, so
  it doesn't end up in logs or exception messages. Read `Connect#password` to
  get it. (cloudamqp/lavinmq#2898)

- `from_io(io)` on a packet type now raises `Error::PacketDecode` if the
  packet has another type. Before, it returned any packet type. (#22)

- Require Crystal >= 1.21.0. (#13)

### Fixed

- `PubComp#to_io` writes the reserved flags as 0, as MQTT 3.1.1 requires.
  Before, it wrote 0b0010. Decoding still accepts 0b0010 from peers on older
  versions of this library. (#15)


## [0.3.1] - 2026-07-28

### Fixed

- Make sure verions in shard.yml is the same as release tag.


## [0.3.0] - 2025-11-14

### Added

- Setting for and validation of max payload size.
- Add MQTT 3.1 support.


