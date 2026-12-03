# TP-Link TDP Wireshark Dissector

A lightweight Lua-based Wireshark dissector for the TP-Link Discovery Protocol (TDP), with initial support for OneMesh communications over UDP port 20002.

## Overview

TP-Link networking devices utilize proprietary discovery and management protocols to facilitate communication between compatible devices on local networks.

Without a compatible dissector, Wireshark may display these communications as unidentified UDP payloads or associate them with unrelated registered service names.

This project provides structured dissection of observed TDP OneMesh packet headers, enabling analysts to inspect protocol fields, filter messages, compare transactions, and investigate protocol behavior directly within Wireshark.

## Features

- Automatic dissection of supported traffic on UDP port 20002.
- Identification of observed TDP OneMesh messages.
- Structured parsing of the 16-byte protocol header.
- Protocol version and message type identification.
- Operation code extraction.
- Payload length validation.
- Message flag extraction.
- Message serial and transaction field extraction.
- Checksum field extraction.
- Raw application payload preservation.
- Custom Wireshark display filters.
- No external Lua dependencies.

## Supported Protocol Structure

The current implementation supports the observed TDP version 1 OneMesh message format.

| Offset | Size | Field |
|---|---:|---|
| 0x00 | 1 byte | Protocol Version |
| 0x01 | 1 byte | Message Type |
| 0x02 | 2 bytes | Operation Code |
| 0x04 | 2 bytes | Payload Length |
| 0x06 | 1 byte | Flags |
| 0x07 | 1 byte | Reserved / Alignment |
| 0x08 | 4 bytes | Message Serial / Transaction ID |
| 0x0C | 4 bytes | Checksum |
| 0x10 | Variable | Application Payload |

Multi-byte header fields are interpreted using big-endian byte ordering.

The dissector currently validates the following conditions before decoding a packet:

- Minimum packet length of 16 bytes.
- Protocol version equal to `0x01`.
- Message type equal to `0xF0`.
- Declared payload length matches the remaining UDP payload length.

These checks reduce the likelihood of incorrectly identifying unrelated UDP traffic as TDP.

Some field names and interpretations remain provisional pending further protocol research.

## Installation

### Requirements

- Wireshark with Lua scripting support enabled.
- A packet capture containing supported TDP traffic.

### Installation Steps

1. Download `tplink_tdp.lua` from this repository.
2. Open Wireshark.
3. Navigate to **Help > About Wireshark > Folders**.
4. Locate the **Personal Lua Plugins** directory.
5. Copy `tplink_tdp.lua` into that directory.
6. Restart Wireshark.
7. Open a compatible packet capture.
8. Apply the display filter `tdp`.

If another third-party dissector is registered to UDP port 20002, it may need to be disabled to prevent conflicting protocol dissection.

## Display Filters

The dissector exposes the following fields for packet filtering and analysis.

| Filter | Description |
|---|---|
| `tdp` | All recognized TDP messages |
| `tdp.version` | Protocol version |
| `tdp.type` | Message type |
| `tdp.opcode` | Operation code |
| `tdp.length` | Declared payload length |
| `tdp.flags` | Message flags |
| `tdp.reserved` | Reserved or alignment field |
| `tdp.serial` | Message serial or transaction identifier |
| `tdp.checksum` | Header checksum field |
| `tdp.payload` | Raw application payload |

### Example Filters

Display OneMesh messages:

`tdp.type == 0xf0`

Display messages containing a specific operation code:

`tdp.opcode == 0x0001`

Display messages with a specific payload length:

`tdp.length == 311`

Display messages originating from a specific IPv4 address:

`tdp && ip.src == 192.168.0.1`

Display all traffic associated with UDP port 20002, including unsupported messages:

`udp.port == 20002`

Individual protocol fields can also be added as custom Wireshark columns for comparative analysis.

## Example Dissection

A supported packet may be displayed as follows:

- TP-Link Discovery Protocol (TDP)
  - Protocol Version: 1
  - Message Type: OneMesh (0xF0)
  - Operation Code: 0x0001
  - Payload Length: 311
  - Flags: 0x11
  - Reserved / Alignment: 0x01
  - Message Serial / Transaction ID: 33
  - Checksum: 0x45321271
  - Message Payload: [Binary Data]

## Use Cases

This project is intended to support:

- Network protocol analysis.
- Passive network enumeration.
- Network troubleshooting.
- Device and protocol fingerprinting.
- IoT network research.
- Proprietary protocol reverse engineering.
- Wireless packet capture analysis.
- Network security research.
- Network inventory and traffic classification.

## Current Limitations

This project is under active development and does not currently provide complete coverage of the TP-Link Discovery Protocol.

Current limitations include:

- Support is restricted to the observed version 1 OneMesh message format.
- Application-layer payloads are not decrypted.
- Checksum values are extracted but not validated.
- Individual flag bits are not interpreted.
- Operation code meanings are not fully documented.
- Hardware serial numbers and device model information are not extracted.
- Compatibility across TP-Link devices and firmware versions has not been comprehensively tested.

The message serial field should not be interpreted as a manufacturer-assigned hardware serial number.

## Development Roadmap

- [x] Basic TDP header dissection.
- [x] OneMesh message identification.
- [x] Payload length validation.
- [x] Custom Wireshark display filters.
- [ ] Validate against additional packet captures.
- [ ] Document operation codes.
- [ ] Identify individual flag meanings.
- [ ] Determine checksum calculation methodology.
- [ ] Support additional TDP message types.
- [ ] Implement structured application payload parsing where possible.
- [ ] Expand device and firmware compatibility documentation.
- [ ] Develop automated dissector regression tests.

## Contributing

Contributions are welcome, particularly in the following areas:

- Protocol documentation.
- Operation code identification.
- Message flag analysis.
- Checksum validation.
- Additional device compatibility testing.
- Bug reports and dissector improvements.

When submitting packet captures, remove sensitive information and ensure that you are authorized to distribute the captured traffic.

## Disclaimer

This is an independent, unofficial protocol analysis project. It is not affiliated with, endorsed by, or maintained by TP-Link.

Protocol interpretations are based on observed network traffic and publicly available research. Undocumented fields may be revised as additional information becomes available.

This software is intended for authorized network analysis, troubleshooting, research, and educational purposes.

## License

This project is distributed under the MIT License. See the LICENSE file for additional information.
