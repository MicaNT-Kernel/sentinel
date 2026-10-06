# Clean-Room Provenance & Interoperability Architecture

> **Policy Statement**: This repository is a clean-room, zero-telemetry implementation of the Windows Security Center (WSC), Antimalware Scan Interface (AMSI), Exploit Guard, and Credential Guard subsystems authored in modern ISO C++23.

---

## 1. Specification Reference
This project was implemented exclusively from first principles using publicly published, open specifications:
- **Microsoft win32metadata** (`microsoft/win32metadata`) for C ABI declarations (`wscapi.dll`, `amsi.dll`, `mpclient.dll`, `mitlib.dll`).
- **Public Windows SDK Headers** (`wscapi.h`, `amsi.h`, `processthreadsapi.h`) for functional interface declarations.
- **EICAR Standard Anti-Virus Test File Specification** for verification.

## 2. Legal Precedent & Fair Use
Under United States copyright law and the landmark Supreme Court decision in *Google LLC v. Oracle America, Inc.* (593 U.S. ___ 2021), the reimplementation of functional declaring interfaces, API method signatures, and structured security provider contracts for binary interoperability is protected fair use.

No proprietary, leaked, or confidential Microsoft source code was viewed, decompiled, or used in the creation of this software.

## 3. Zero-Telemetry Policy
Unlike standard commercial endpoint agents that bundle telemetry beacons, remote analytics trackers, and behavioral data collectors, Sentinel contains zero telemetry hooks by design.
