# 오프라인 멀티테넌트 Pi 에이전트 플랫폼 기술 스펙

- **문서 상태:** Draft v0.3.2 (구현 진행 중 계속 개정)
- **기준일:** 2026-11-28
- **최종 개정일:** 2026-11-28. 기준일 이후의 개별 개정 이력은 `git log -- SPEC.md`를 기준으로 한다.
- **개정 사유:** v0.3.1 이후 구현에 머지된 canonical text 한도, audit·gateway·Workspace 보존(retention), turn lease 갱신과 abort 동작을 본문에 반영
- **배포 형태:** 완전 오프라인 셀프호스팅
- **핵심 기술:** Pi Agent Core, stock workerd, celld, Computer-inspired Workspace, sandboxd, NsJail, Docker, Firecracker
- **주요 목표:** 사용자별 Pi 및 extension lifecycle 완전 분리, 선택형 실행 환경, 간단한 설치, 확장 가능한 MCP·바이너리 연동

### v0.3.2 주요 변경점

v0.3.2는 v0.3.1 이후 구현에 머지된 동작을 본문에 반영하는 개정이다. 아래 항목은 reference 구현이 이미 따르는 규칙이다.

- 연속 non-starter가 30개를 넘는 text는 고쳐 쓰지 않고 거부하며, run을 golang.org/x/text 규칙(compatibility decomposition과 앞 문자와 결합하는 starter 포함)으로 센다 (§17.4.1)
- credential·account audit chain을 seal된 segment로 나누고, chain prefix checkpoint, checkpoint 기반 truncation, PAT 사용 audit 간격, 없는 username의 고정 크기 기록을 정의 (§37.10, §48.4)
- Model/MCP Gateway native aggregate의 settled invocation 보존 기간과 정리 규칙을 정의하고, Model quota를 outstanding reservation 상한으로 명시 (§27.8, §28.4)
- turn lease를 activation 시 발급하고 TTL(최대 5분) 단위로 activation + `maxTurnWallClock`(기본 2시간)까지 갱신. queued turn 취소와 abort 요청·종결 broker 연산을 정의하고 §45 예시의 `turnAuthorityTtl`을 5분 상한에 맞춤 (§15.3, §29.7, §34, §34.1, §34.4, §35.7, §45)
- state-app Audit cell의 서명 checkpoint, prefix prune, `audit.status`, append headroom과 고정된 checkpoint signer key (§36.12, §48.4)
- Workspace의 최근 revision과 읽기용으로 고정된 snapshot을 유지하고 오래된 record를 cell별 인증 archive로 옮기는 규칙 (§16.4, §18.3)

### v0.3.1 주요 변경점

v0.3.1은 v0.3 구현 기준선에서 이미 채택된 결정을 본문에 반영하는 개정이다. 새 wire 계약을 도입하지 않으며, 본문과 결정 기록이 다르면 이 개정 이후의 본문을 따른다.

- AgentEngine 계약을 `startTurn`/`resumeTurn` iterator에서 engine-step grant 아래의 `step()` 한 번 = durable boundary 하나로 교체하고, `AgentCheckpoint`에 genesis, `checkpointSequence`, predecessor digest를 추가 (§9.2, [ADR-001])
- TurnAuthority 발급·갱신 주체를 Session DO로 고정 (§9.4, §29.2, §29.7)
- turn status 6종과 effect state 5종(`blocked` 포함)을 분리하고 각각의 전이표를 정의 (§15.3–15.4, [ADR-003])
- 불변 `policySnapshotDigest`와 즉시 회전하는 `authorizationGeneration`/`emergencyOverlayDigest`로 `policyGeneration`을 대체 (§12.1, §15.2, §29, [ADR-008])
- dispatch permit과 single-start claim을 effect sandwich에 명시 (§33.2, §35.1, [ADR-002])
- invocation ledger 상태 × replay policy × start claim 전체 복구 결정표와 시작 유예(start grace)를 정의하고 용어를 `absent`로 통일 (§35.4, §35.7, §49.3)
- GC를 guard record, protect-before-reference, two-epoch 삭제로 교체 (§16.4, [ADR-007])
- structured digest의 deterministic CBOR profile과 Unicode 15.0.0 고정 NFC를 명시 (§17.4.1, [ADR-006], [ADR-015])
- workspace write lease를 invocation 결속·갱신·최대 보유 시간·strict FIFO 모델로 교체 (§18.1–18.4, [ADR-005], [ADR-009])
- turn queue의 strict FIFO 규칙을 명시하고, 설정 schema에 없는 `sessions.concurrentTurnPolicy`와 `sandboxScope: workspace`를 예약으로 표시 (§25, §34.1)
- `needs_confirmation`이 terminal이 아님을 명시 (§34.4)
- §45 설정 예시를 parser가 받는 완전한 문서로 교체하고 기본값이 없음을 명시. §46은 §45를 참조 (§45, §46)
- 공개 오류 모델(code ↔ HTTP status)과 SSE 이벤트 이름을 구현과 일치시킴 (§36.6, §36.13, [ADR-010])

[ADR-001]: docs/architecture/decisions.md#adr-001-agent-execution-ends-at-every-durable-boundary
[ADR-002]: docs/architecture/decisions.md#adr-002-session-do-issues-an-opaque-dispatch-permit
[ADR-003]: docs/architecture/decisions.md#adr-003-turn-status-and-effect-state-are-separate
[ADR-004]: docs/architecture/decisions.md#adr-004-composite-operations-flatten-to-sequential-leaf-effects
[ADR-005]: docs/architecture/decisions.md#adr-005-workspace-leases-are-invocation-bound-and-renewable
[ADR-006]: docs/architecture/decisions.md#adr-006-structured-digests-use-deterministic-cbor
[ADR-007]: docs/architecture/decisions.md#adr-007-gc-uses-protect-before-reference-and-two-epoch-deletion
[ADR-008]: docs/architecture/decisions.md#adr-008-immutable-policy-and-live-emergency-fencing-are-distinct
[ADR-009]: docs/architecture/decisions.md#adr-009-authority-local-queues-are-strict-fifo
[ADR-010]: docs/architecture/decisions.md#adr-010-public-idempotency-is-durable-and-scoped
[ADR-015]: docs/architecture/decisions.md#adr-015-json-numbers-reach-canonical-cbor-only-through-versioned-wrappers

### v0.3 주요 변경점

- AgentEngine ↔ SessionHost 이벤트/커밋 프로토콜과 `AgentEvent`/`AgentCheckpoint` 스키마를 명시 (§9.2.1–9.2.2)
- turn당 순차 effect 불변식을 명문화하고 병렬 tool call의 결정적 직렬화 규칙을 도입 (§9.2.3, §15.3, 불변식 36)
- TurnAuthority TTL을 신규 broker call admission의 상한으로 한정하고 lease-bound mid-turn renewal을 정의하여 장기 native command(TTL 초과)와의 모순을 해소 (§29.7, §46.1)
- workspace manifest를 대형 트리에 맞게 directory 단위 tree object 구조로 확장하고 path 정규화/한계 규칙을 명시 (§17.4)
- overlayfs upperdir 기반 가속 diff 경로와 backend별 materialization 전송(Firecracker는 host-built block image)을 명시 (§17.5, §17.8)
- workspace write lease 대기 정책과 read-only invocation 경로를 추가 (§18.1, §18.6)
- celld state plane에 요구하는 내구성 계약(단일 writer, commit durability, 복제 RPO)과 백업 RPO/RTO 목표를 명문화 (§15.8, §44.3)
- MCP protocol version pin, server-initiated request 기본 거부, notification/resources 정책을 추가 (§27.6)
- 인증 모델(local account/PAT/선택적 LAN IdP), 시간 동기화, kernel baseline, audit tamper resistance를 강화 (§37.10, §40.4, §44.1, §48.4)
- 데이터 삭제/export semantics, blob upload quota reservation, 증분 GC 절차, ExtensionState migration 체이닝 규칙을 명시 (§36.12, §17.6, §16.4, §11.7)
- 주요 위험 표, acceptance test, 최종 불변식(36–38)을 위 변경에 맞춰 갱신 (§52, §53, §55)
- release/bundle 예시 버전을 0.3.0으로 갱신하고 architecture별 bundle 정책을 명시 (§42)

### v0.2 주요 변경점

- Session DO를 turn/effect durable state machine의 단일 authority로 고정
- Pi와 플랫폼이 중복 operation state machine을 갖지 않도록 `AgentEngine` 경계 도입
- Worker Loader에 compatibility date/flags/resource limit 및 content-addressed Worker identity 명시
- capability를 장기 bearer token이 아닌 stable broker binding + per-turn authority 모델로 변경
- Workspace commit에 invocation ledger, request digest, commit ID와 crash recovery protocol 도입
- extension별 native package를 `ExecutionEnvironmentRevision`으로 합성하는 모델 도입
- 일회성 `exec()` 중심 API를 장기 process/stdin MCP를 지원하는 `spawn/attach/writeStdin/wait` 모델로 확장
- upstream `computerd`를 core dependency에서 제거하고 최소 공통 guest/container agent인 `sandboxd` 도입
- NsJail을 저오버헤드 native execution backend로 추가
- Runtime Revision 교체를 candidate → health check → CAS activation 방식의 staged activation으로 변경
- workspace manifest/content-addressed blob, ACL/quota/GC, API idempotency와 SSE replay를 명시
- host daemon은 Go, Worker/state/extension runtime은 TypeScript를 기본 구현 언어로 고정

---

## 1. 개요

본 시스템은 여러 사용자가 각자 독립적인 Pi 에이전트와 extension 조합을 구성하여 사용할 수 있는 완전 오프라인 셀프호스팅 챗봇 서버다.

각 세션은 다음 요소를 독립적으로 가진다.

- Pi 인스턴스
- extension 집합
- extension lifecycle hook graph
- extension 전역 상태
- 시스템 프롬프트와 모델 설정
- MCP 연결 설정
- workspace 연결
- native execution backend
- 보안 정책과 리소스 제한

가장 중요한 실행 불변식은 다음과 같다.

> **하나의 세션은 하나의 Dynamic Worker isolate, 하나의 Pi 인스턴스, 하나의 extension graph를 가진다.**

```text
one session
    =
one workerd Dynamic Worker isolate
    =
one Pi instance
    =
one extension set
    =
one lifecycle-hook graph
```

같은 사용자가 여러 대화를 동시에 실행하더라도 각 대화는 별도의 Pi isolate를 가진다.

```text
User A
├── Session A1
│   └── Pi Worker isolate
│       ├── Extension X
│       └── Extension Y
│
└── Session A2
    └── Pi Worker isolate
        ├── Extension X
        └── Extension Z
```

사용자가 선택한 extension은 해당 세션의 Pi Worker 안에서 직접 로드한다. 따라서 기존 Pi extension이 사용하는 lifecycle hook, 전역 상태, 도구 등록, 메시지 변환을 세션별로 자연스럽게 분리할 수 있다.

다만 Pi Worker는 **durable authority가 아니다**. 대화, turn의 durable program counter, 외부 effect의 intent/settlement, runtime pointer, 완료된 tool 결과는 Session DO가 권위 있는 상태로 보유한다. Pi는 이 상태를 읽어 한 단계씩 실행하는 `AgentEngine` 역할을 맡는다.

Native process는 Pi Worker 내부에서 직접 실행하지 않는다. 모든 native process는 다음 세 backend 중 정책에 맞는 `ExecutionProvider`를 통해 실행한다.

- `nsjail`: Linux namespace/seccomp/cgroup 기반의 저오버헤드 process sandbox
- `docker`: OCI container 기반의 범용 sandbox
- `firecracker`: 별도 guest kernel을 갖는 microVM sandbox

`nsjail`과 Docker는 모두 host kernel을 공유한다. 따라서 hostile native code에 대해 host-kernel escape까지 포함한 강한 경계를 요구하면 Firecracker를 선택해야 한다.

또한 workerd isolate만 사용하는 agent 모드는 V8/workerd runtime escape 위험을 수용하는 저비용 격리 모드다. 악의적 JavaScript extension을 실행해야 할 경우에는 workerd process 자체를 별도의 OS/VM 경계에 넣는다.

## 2. 핵심 설계 결정

| 항목 | 결정 |
|---|---|
| Pi 실행 단위 | 세션별 Dynamic Worker isolate |
| Pi 실행 책임 | 모델/도구 step 실행; durable turn state의 authority가 아님 |
| Durable turn/effect authority | celld의 Session Durable Object |
| Extension 위치 | 해당 세션 Pi Worker 안에 직접 로드 |
| Extension 설정 변경 | 기존 isolate 수정이 아니라 새 Runtime Revision 생성 |
| Runtime 교체 | candidate 생성 → read-only health check → CAS activation → old drain |
| Pi Worker 역할 | 재생성 가능한 실행 캐시 |
| Workspace authoritative state | celld의 Workspace DO + content-addressed blob store |
| Sandbox filesystem | Workspace DO의 일시적인 projection |
| Native execution | NsJail, Docker, Firecracker 또는 unkernel |
| 기본 reference backend | Docker; lightweight profile에서는 NsJail |
| 강화된 native backend | Firecracker |
| Native package resolution | extension 요구사항 합집합을 `ExecutionEnvironmentRevision`으로 resolve |
| Sandbox control agent | 공통 `sandboxd`; upstream computerd는 optional experimental provider |
| Agent 격리와 native 격리 | 서로 독립적인 설정 |
| Capability | stable broker binding + 짧은 per-turn authority |
| 외부 effect 보장 | prepare → dispatch → external commit → settle; exactly-once 가정 금지 |
| 외부 네트워크 | 기본 차단 |
| MCP | 중앙 MCP Gateway 경유 |
| stdio MCP | 선택된 NsJail/Docker/Firecracker 환경 안의 장기 process로 실행 |
| 설치 | 단일 air-gap bundle과 `platformctl` |
| 구현 언어 | host daemon/CLI는 Go, Worker/state/extension runtime은 TypeScript |
| 기본 배포 | 단일 노드 |
| 확장 배포 | state, agent, compute node 분리 가능 |
| Turn 내 effect 동시성 | 한 시점에 최대 하나의 in-flight external effect; 병렬 tool call은 결정적 직렬화 |
| Turn Authority 수명 | 짧은 TTL(신규 admission 상한) + lease-bound mid-turn renewal |
| Workspace diff | full-scan을 correctness baseline으로, overlayfs upperdir를 가속 경로로 |

### 단일 durable program counter 원칙

Session/turn 하나에 durable한 실행 위치를 나타내는 상태기계가 둘 이상 존재해서는 안 된다.

초기 구현에서는 다음 모델을 사용한다.

```text
Session DO
  └── authoritative turn/effect state machine
        │
        ▼
Pi AgentEngine
  └── one-step execution kernel
```

향후 upstream Pi `AgentHarness`가 필요한 restore/hook 경로를 안정적으로 제공하여 이를 채택하더라도, 플랫폼에 두 번째 operation journal을 추가해서는 안 된다. 그 경우 Session DO는 AgentHarness가 사용하는 durable storage backend가 되며, 상태기계 authority는 하나로 유지해야 한다.

## 3. 목표

### 3.1 기능 목표

시스템은 다음 기능을 제공해야 한다.

1. 사용자별 extension 선택 및 설정
2. 세션별 Pi 및 lifecycle hook 완전 분리
3. 사용자별 시스템 프롬프트와 모델 설정
4. 파일을 영속적으로 관리하는 workspace
5. NsJail, Docker, Firecracker, unkernel 중 native 실행 환경 선택
6. Python, Node.js, LibreOffice, ffmpeg 등 native binary 실행
7. local stdio MCP와 LAN Streamable HTTP MCP 연결
8. 사용자별 권한, 리소스 제한, 네트워크 정책
9. 오프라인 설치와 업그레이드
10. 세션 및 sandbox 장애 이후 상태 복구
11. 외부 side effect의 crash-consistent replay/confirmation 정책
12. 향후 브라우저, CUA, PPT, Excel 등의 실행기 추가
13. 단일 노드에서 시작하여 여러 노드로 확장

### 3.2 보안 목표

- 정상적인 extension 코드 경로를 통한 세션 간 메모리 접근 방지
- 다른 사용자의 설정, lifecycle hook, tool registry 접근 방지
- 다른 workspace 접근 방지
- extension의 임의 네트워크 접근 방지
- native binary에 대한 CPU, 메모리, PID, 디스크, 시간 제한
- secret 값을 extension에 직접 노출하지 않는 구조
- Docker daemon socket과 `/dev/kvm`, host namespace control API의 사용자 코드 노출 방지
- stale turn, stale agent shard, stale sandbox의 요청을 fencing으로 거부
- 손상된 agent shard 또는 sandbox의 즉시 폐기 가능성
- 보안 수준과 비용 사이의 명시적인 선택 제공
- shared-kernel backend(NsJail/Docker)와 microVM backend(Firecracker)의 경계를 UI와 audit에서 명확히 표시

### 3.3 운영 목표

- 인터넷 연결 없이 설치 가능
- 단일 명령으로 초기 설치
- NsJail-only, Docker-only, Firecracker-only, Full 구성을 지원
- 하나의 기본 설정 파일로 운영 가능
- 자동 사전 점검과 통합 진단 제공
- 주요 바이너리, rootfs, image, kernel의 digest 고정
- 롤백 가능한 업그레이드
- authoritative state와 ephemeral cache를 명확히 분리

### 3.4 성능 목표

- 짧은 native 명령은 NsJail backend에서 container daemon round-trip 없이 낮은 시작 지연을 목표로 한다.
- 동일 workspace의 sandbox는 정책이 허용하는 범위에서 재사용할 수 있다.
- workerd shard와 sandbox cache는 메모리 압력 시 언제든 폐기할 수 있어야 한다.
- 성능 최적화가 durable correctness 또는 fencing을 우회해서는 안 된다.

## 4. 비목표

초기 버전에서는 다음을 목표로 하지 않는다.

- shared workerd mode에서 악의적 extension에 대한 완전한 VM 수준 보안
- NsJail 또는 Docker에서 host-kernel escape에 대한 VM 수준 보안 제공
- 실행 중인 Linux 프로세스의 NsJail↔Docker↔Firecracker 실시간 이전
- 서로 다른 session의 Pi 인스턴스 공유
- 기존 Pi CLI 전체를 수정 없이 workerd에서 실행
- Pi와 플랫폼이 각각 별도의 durable turn state machine을 유지하는 구조
- extension의 임의 Node.js builtin 사용
- 사용자가 Docker socket, NsJail launcher privilege, Firecracker API를 직접 호출하는 기능
- 인터넷 extension marketplace
- 범용 Kubernetes scheduler
- Windows 또는 macOS 호스트 지원
- native sandbox 안의 프로세스 상태 영속화
- 분산 파일시스템 자체 구현
- 동적 OCI layer 합성 또는 매 turn마다 custom rootfs를 빌드하는 기능
- exactly-once external side effect 보장
- 하나의 turn 안에서 복수 external effect의 병렬 실행 (§9.2.3의 직렬화 규칙으로 대체)
- workspace write lease의 path 단위 분할

## 5. 용어

| 용어 | 의미 |
|---|---|
| Tenant | 하나의 조직 또는 보안 경계 |
| User | Tenant에 소속된 사용자 |
| Workspace | 영속적인 파일 및 프로젝트 상태 |
| Session | 하나의 대화 및 Pi 실행 단위 |
| Turn | Session 안의 하나의 사용자 입력부터 terminal assistant 결과까지의 durable operation |
| Effect | model call, tool call, workspace commit 등 Session 밖에서 결과가 발생할 수 있는 작업 |
| Runtime Revision | extension, 설정, prompt, workerd compatibility와 policy를 고정한 불변 agent 실행 버전 |
| Runtime Pointer | active/candidate/previous Runtime Revision을 가리키는 Session DO 상태 |
| Agent Bundle | Pi runtime과 선택된 extension 모듈의 묶음 |
| AgentEngine | Session DO의 durable state를 입력으로 받아 Pi step을 실행하는 adapter 경계 |
| Pi Worker | 세션별로 생성되는 Dynamic Worker |
| Agent Placement | Pi Worker가 배치되는 workerd process 및 optional outer sandbox 정책 |
| Execution Backend | native process를 실행하는 `nsjail`, `docker`, `firecracker`, `unkernel`, `gvisor`, `kata` provider |
| Execution Environment Revision | 여러 extension의 native package 요구를 합성한 immutable toolchain 환경 |
| Sandbox | native binary 또는 고위험 workerd를 격리하는 실행 환경 |
| sandboxd | sandbox 내부에서 process lifecycle과 workspace projection을 중개하는 최소 공통 agent |
| Workspace DO | authoritative workspace metadata/revision state를 저장하는 celld 객체 |
| Workspace Blob | content-addressed file content object |
| Workspace Commit | base revision, mutation set, invocation ID를 검증해 새 revision을 만드는 원자적 변경 |
| Invocation Ledger | 동일 invocation의 외부 commit 중복 적용을 막고 이전 결과를 조회하는 durable 기록 |
| Stable Broker Binding | Pi Worker에 주입되는 장기 수명의 RPC binding; bearer secret이 아님 |
| Turn Authority | Session DO가 발급하며 현재 turn lease/placement/authorization generation에 묶인 짧은 opaque 권한 객체 |
| Capability | 특정 주체가 제한된 서비스 동작을 수행하도록 하는 권한 모델의 총칭 |
| Broker | authority를 검증하고 실제 서비스 호출을 중개하는 플랫폼 구성요소 |
| Fencing Generation | stale owner/worker/sandbox의 늦은 write를 거부하기 위한 단조 증가 generation |
| Engine Step | committed checkpoint 하나와 미소비 settlement 최대 하나를 입력으로 durable boundary 하나를 반환하는 AgentEngine 호출 단위 |
| Dispatch Permit | Session DO가 dispatch attempt를 durable하게 기록한 뒤 발급하는, 외부 I/O admission용 opaque 권한 |
| Start Claim | broker가 provider I/O 직전에 소비하는, dispatch attempt당 한 번만 성립하는 durable 시작 기록 |
| AgentCheckpoint | turn durable program counter의 engine-opaque payload와 플랫폼 소유 envelope |
| Read-only Invocation | write lease 없이 고정 revision snapshot에서 실행되는 native 실행 경로 |

이 문서에서 다음 용어를 규범적으로 사용한다.

- **MUST:** 반드시 구현
- **MUST NOT:** 구현 금지
- **SHOULD:** 특별한 이유가 없다면 구현
- **MAY:** 선택 구현

## 6. 전체 아키텍처

```text
┌─────────────────────────────────────────────────────────────────────┐
│                         Client / Web UI                             │
└───────────────────────────────┬─────────────────────────────────────┘
                                │ HTTPS / SSE / WebSocket
                                ▼
┌─────────────────────────────────────────────────────────────────────┐
│                           platformd                                 │
│                                                                     │
│ API Gateway        Auth / Tenant / ACL     Session Scheduler        │
│ Policy Engine      Extension Registry      Capability Broker        │
│ Model Gateway      MCP Gateway             Artifact / Secret        │
└───────────────┬─────────────────┬───────────────────┬───────────────┘
                │                 │                   │
                ▼                 ▼                   ▼
┌─────────────────────┐  ┌───────────────────┐  ┌─────────────────────┐
│        celld        │  │ agentd / workerd  │  │      executord      │
│                     │  │                   │  │                     │
│ User DO             │  │ SessionHost       │  │ NsJailProvider      │
│ Session DO          │  │ Worker Loader     │  │ DockerProvider      │
│ Workspace DO        │  │                   │  │ FirecrackerProvider │
│ ExtensionState DO   │  │ Pi session A      │  └──────────┬──────────┘
│ Audit DO            │  │ Pi session B      │             │
└──────────┬──────────┘  └─────────┬─────────┘             │
           │                       │ stable bindings        │
           │                       │ + turn authority       │
           │                       └───────────────┬─────────┘
           │                                       │
           ▼                                       ▼
┌─────────────────────┐               ┌────────────────────────────────┐
│ Validated Object    │               │        Native Sandboxes         │
│ Store               │               │                                │
│                     │               │ NsJail jail                     │
│ celld-state         │               │ └── sandboxd                    │
│ workspace-blobs     │               │                                │
│ artifacts           │               │ Docker container               │
│ bundles             │               │ └── sandboxd                    │
│ backups             │               │                                │
└─────────────────────┘               │ Firecracker microVM            │
                                      │ └── sandboxd                    │
                                      └────────────────────────────────┘
```

### 6.1 권한 분리

`platformd`는 Docker socket, `/dev/kvm`, host mount namespace 조작 권한을 가져서는 안 된다. 이러한 권한은 `executord`에만 존재한다.

`agentd`는 workerd process와 cgroup을 관리하지만 Worker Loader API를 직접 호출하지 않는다. Worker Loader는 workerd 안의 trusted TypeScript `SessionHost` Worker가 호출한다.

```text
agentd (Go)
  └── workerd process
       └── SessionHost Worker (trusted TS)
            └── LOADER.get(...)
                 └── Dynamic Pi Worker
```

### 6.2 상태와 실행 경계

```text
Durable authority
├── Session DO       conversation / turn / effect / runtime pointer
├── Workspace DO     tree metadata / revision / lease / invocation ledger
├── Object Store     file blobs / bundles / artifacts / replicated celld state
└── ExtensionState   versioned persistent extension state

Ephemeral cache
├── Dynamic Pi Worker
├── workerd shard
├── sandboxd process
├── NsJail jail
├── Docker container
└── Firecracker microVM
```

Ephemeral component의 손실만으로 durable operation의 성공 여부가 바뀌어서는 안 된다.

## 7. 격리 모델

본 시스템은 Agent Isolation과 Native Execution Isolation을 독립적으로 관리한다. 두 축을 섞어 하나의 "보안 등급"으로 표현해서는 안 된다.

### 7.1 Agent Isolation

Agent Isolation은 Pi와 JavaScript/Wasm extension이 어느 workerd process와 outer sandbox를 공유하는지 결정한다.

```text
Pi Worker
├── lifecycle hooks
├── extension globals
├── tool registry
├── message transforms
└── extension-local ephemeral state
```

Agent Isolation의 두 축은 다음과 같다.

```yaml
agentIsolation:
  processScope: shared   # shared | tenant | session
  outerIsolation: none  # none | nsjail | docker | firecracker
```

- `processScope`는 V8/workerd escape 시 blast radius를 결정한다.
- `outerIsolation`은 workerd process를 host kernel/VM 경계 안에 추가로 넣을지 결정한다.
- unreviewed hostile extension의 reference policy는 `processScope=session`, `outerIsolation=firecracker`다.

### 7.2 Native Execution Isolation

Native Execution Isolation은 Python, ffmpeg, LibreOffice, 브라우저, stdio MCP 등 native process의 경계를 결정한다.

```text
native execution
├── Python
├── Node.js
├── ffmpeg
├── LibreOffice
├── Chromium
└── stdio MCP server
```

지원 backend:

| Backend | 격리 경계 | 장점 | 주요 위험/제약 |
|---|---|---|---|
| `nsjail` | Linux namespaces + cgroup + seccomp, host kernel 공유 | 매우 낮은 시작 비용, daemon 불필요, 세밀한 syscall/mount 정책 | rootfs/image 관리 직접 필요, kernel escape는 host 영향 |
| `docker` | OCI container namespaces + cgroup + seccomp, host kernel 공유 | package/image 생태계, 운영 편의 | Docker daemon TCB, kernel escape는 host 영향 |
| `firecracker` | KVM microVM + guest kernel | host kernel과 guest workload 사이 강한 경계 | 메모리/부팅/이미지 관리 비용, KVM 필요 |

`nsjail`은 Docker와 같은 OCI container engine은 아니지만 플랫폼 관점에서는 동일한 `ExecutionProvider` contract를 구현하는 lightweight sandbox backend다.

### 7.3 두 축의 독립성

사용자가 Firecracker를 native backend로 선택해도 Pi extension 자체는 기본적으로 workerd 안에서 실행된다. 반대로 Pi Worker를 Firecracker에 넣더라도 native tool이 자동으로 Firecracker 안에서 실행되는 것은 아니다.

예:

```yaml
agentIsolation:
  processScope: tenant
  outerIsolation: none

execution:
  backend: firecracker
```

위 설정은 JavaScript extension은 tenant workerd process를 공유하고, native tool만 Firecracker에서 실행한다.

### 7.4 공유 kernel 위험

NsJail과 Docker는 서로 구현 방식은 다르지만 host kernel을 공유한다. 따라서 다음을 MUST 명시한다.

- UI와 audit에서 실제 backend 표시
- hostile native code의 기본 권장 backend는 Firecracker
- NsJail/Docker 선택은 host kernel attack surface를 수용하는 정책임을 문서화
- backend fallback으로 보안 수준을 낮추지 않음

## 8. Agent Placement Profile

모든 profile에서 세션마다 별도의 Dynamic Worker isolate를 사용한다. Profile은 실제로는 `processScope`와 `outerIsolation`의 조합이며, 아래 이름은 편의 alias다.

### 8.1 `shared-workerd`

```text
workerd process
├── Session A isolate
│   └── Pi + extensions
├── Session B isolate
│   └── Pi + extensions
└── Session C isolate
    └── Pi + extensions
```

정규화된 값:

```yaml
processScope: shared
outerIsolation: none
```

특성:

- 가장 낮은 리소스 사용량
- 세션별 global state와 lifecycle hook 분리
- 세션별 broker binding 분리
- 하나의 workerd process를 여러 tenant가 공유 가능
- workerd/V8 escape 시 같은 shard의 모든 resident session이 잠재적 영향 범위

사용 조건:

- 플랫폼이 직접 작성하거나 review한 extension
- 제한된 내부 사용자
- 높은 밀도가 중요한 환경

### 8.2 `tenant-workerd`

```text
workerd process for Tenant A
├── Session A1 isolate
└── Session A2 isolate

workerd process for Tenant B
├── Session B1 isolate
└── Session B2 isolate
```

```yaml
processScope: tenant
outerIsolation: none
```

특성:

- 세션별 isolate 유지
- tenant별 OS process
- runtime escape의 blast radius를 tenant 단위로 제한
- process별 cgroup CPU/memory limit 가능

### 8.3 `session-workerd`

```yaml
processScope: session
outerIsolation: none
```

세션마다 별도 workerd OS process를 사용한다. VM 경계는 아니지만 shard 간 메모리/프로세스 blast radius를 가장 작게 만든다.

### 8.4 `sandboxed-workerd`

workerd process 자체를 외부 sandbox에 넣는다.

```text
Outer Sandbox
└── workerd process
    └── one or more Pi session isolates
```

지원 outer isolation:

- `nsjail`: 낮은 오버헤드의 shared-kernel outer sandbox
- `docker`: OCI 운영 편의가 필요한 shared-kernel outer sandbox
- `firecracker`: hostile extension에 권장되는 guest-kernel 경계

고위험 extension의 reference profile:

```yaml
processScope: session
outerIsolation: firecracker
```

### 8.5 Trust class 기반 최소 정책

| Trust class | 최소 process scope | 최소 outer isolation |
|---|---|---|
| `platform-reviewed` | shared | none |
| `tenant-reviewed` | tenant | none |
| `signed-third-party` | tenant | nsjail 또는 docker |
| `unreviewed` | session | firecracker |

사용자는 자신의 정책을 더 강하게 만들 수 있지만 낮출 수 없다.

### 8.6 Shard 운영 정책

shared/tenant workerd는 다음 제한을 MUST 가진다.

- shard cgroup memory limit
- shard CPU quota
- 최대 resident session 수
- 최대 lifetime
- admission memory watermark
- OOM/heap pressure 이후 shard recycle
- source-map 기반 host-side stack remapping

per-isolate heap limit만으로 전체 shard RSS를 제어할 수 있다고 가정해서는 안 된다.

Manager가 shard resource observation을 적용할 때는 RSS, pressure, drain,
shard 제거 또는 stop scheduling을 변경하기 전에 정확한
`(agentInstanceID, shardID, shardGeneration)`과 그 generation 안에서 엄격히
증가하는 `observationSequence`를 MUST 검증해야 한다. stale identity와 중복 또는
감소한 sequence는 어떤 Manager 상태도 변경해서는 안 된다. `ObservedAt`은 비어
있지 않은 진단 메타데이터여야 하지만 ordering, freshness, maximum lifetime 또는
drain 판단의 권위로 사용해서는 안 된다. Maximum lifetime은 observation의 벽시계가
아니라 Manager composition이 소유하거나 검증한 trusted time source를 기준으로 MUST
강제하며, 신뢰되지 않은 workload caller가 그 시각을 선택해서는 안 된다.

## 9. Pi 세션 실행 모델

### 9.1 세션과 Worker의 대응

Worker identity는 사람이 지정한 revision 문자열만으로 결정하지 않고 content-addressed runtime identity를 포함해야 한다.

```text
sessionId
+ runtimeRevisionDigest
+ piAdapterAbi
+ workerdCompatibility
            │
            ▼
pi/{sessionId}/{runtimeIdentityDigest}
            │
            ▼
Dynamic Worker isolate
```

예:

```text
pi/sess_01J8XYZ/sha256-68f0...
```

하나의 Pi Worker에는 다음이 포함된다.

```text
Pi Worker
├── platform AgentEngine adapter
├── selected Pi agent-core subset
├── selected extension modules
├── immutable extension configuration
├── immutable session configuration
├── lifecycle hook dispatcher
├── tool registry
└── stable scoped service bindings
```

### 9.2 Durable state ownership

초기 구현에서 Session DO가 turn과 effect의 유일한 durable state machine이다.

```text
Session DO state
      │
      │ exact durable program counter
      ▼
AgentEngine.step()
      │
      ├── model request intent
      ├── tool request intent
      └── internal Pi event
```

Pi runtime은 별도의 authoritative operation journal을 유지해서는 안 된다.

규범 interface([ADR-001]):

```ts
interface AgentEngine {
  step(context: EngineStepContext): Promise<EngineStepResult>;
  abortTurn(turnId: string): Promise<void>;
}

interface EngineStepContext {
  authority: OpaqueTurnAuthority;      // engine-step grant에 결속된 opaque handle
  checkpoint: AgentCheckpoint;         // Session DO에 commit된 최신 checkpoint
  settlement?: EngineSettlement;       // 아직 소비되지 않은 effect settlement, 최대 1개
  emitDelta?: (delta: NormalizedValue) => void | Promise<void>;  // ephemeral 출력
}

type EngineStepResult =
  | { kind: "checkpoint"; checkpoint: AgentCheckpoint }
  | { kind: "effect_request"; checkpoint: AgentCheckpoint; request: EffectIntent }
  | { kind: "turn_complete"; checkpoint: AgentCheckpoint; result: TurnResult }
  | { kind: "turn_error"; checkpoint: AgentCheckpoint; error: AgentError };
```

초기 구현체:

```text
LowLevelPiAgentEngine
```

향후 upstream AgentHarness를 채택할 경우:

```text
PiAgentHarnessEngine
```

단, 이 경우에도 플랫폼의 별도 turn program counter와 AgentHarness program counter를 동시에 authoritative하게 유지해서는 안 된다. Session DO/SessionStorage가 하나의 transaction domain으로 동작하도록 adapter를 재설계해야 한다.

#### 9.2.1 Engine step과 커밋 프로토콜

engine 호출 하나는 committed checkpoint 하나와 미소비 settlement 최대 하나를 소비하고, durable boundary 정확히 하나를 반환한 뒤 끝난다. 외부 I/O를 사이에 두고 suspend된 iterator는 남지 않는다.

```text
SessionHost                           Session DO
    │ AcquireEngineStep ────────────────▶ │ active effect가 없거나 settled인지 확인
    │ ◀──── engine-step grant             │ + committed checkpoint + 미소비 settlement
    │ AgentEngine.step()                  │
    │   (ephemeral delta stream)          │
    │ CommitEngineEvent(boundary) ──────▶ │ 하나의 transaction으로 commit
    │ ◀──── committed event sequence      │ (+ prepared effect, preparation permit)
```

규칙(MUST):

- SessionHost는 step 전에 Session DO에서 engine-step grant를 받는다. grant는 tenant, user, session, turn, turn lease·placement·authorization generation, `policySnapshotDigest`, `emergencyOverlayDigest`, expected event sequence, 입력 checkpoint digest, step budget, deadline에 결속된다. Session DO만 grant를 발급한다.
- active effect가 `prepared`, `dispatched`, `externally_committed`, `blocked` 중 하나이면 grant를 발급하지 않는다. 다음 step은 그 effect가 `settled`가 된 뒤에만 시작한다.
- step budget의 durable boundary 수는 1로 고정한다. ephemeral delta는 budget의 바이트 한도 안에서 boundary commit 전에 client stream으로 보낼 수 있지만 durable state가 아니며 복구 근거가 되지 않는다.
- `CommitEngineEvent`는 grant, expected event sequence, checkpoint chain을 대조한 뒤 다음을 하나의 Session DO transaction으로 commit한다: settlement 소비 기록, 다음 checkpoint, 이전 active effect 해제, 그리고 `effect_request`이면 다음 effect의 `prepared` 기록과 preparation permit 발급. 이 transaction 전에 crash하면 같은 settlement가 다시 주입되고, 이후에 crash하면 다시 주입되지 않는다.
- commit이 거부되거나 grant가 만료되면 그 step의 출력은 아무 효과도 남기지 않는다. SessionHost는 새 grant로 같은 committed checkpoint에서 step을 다시 수행한다. AgentEngine은 step이 임의 시점에 폐기될 수 있다고 가정해야 하며, 이는 §11.2의 replay semantics와 같다.
- AgentEngine은 한 step에서 external intent를 최대 하나(`effect_request`)만 반환한다. 그 settlement를 입력으로 받기 전까지 다음 intent를 만들 수 없다. 이것이 §15.3 순차 effect 불변식의 engine-side 표현이다.
- 대기 중인 tool call과 lifecycle 위치는 checkpoint bytes에 기록한다. adapter 내부에서 upstream iterator를 쓸 수 있으나 step 경계를 넘어 유지해서는 안 된다.
- `abortTurn`은 best-effort 실행 중단 신호다. durable abort authority는 Session DO다(§34.4).

#### 9.2.2 AgentCheckpoint

```ts
interface AgentCheckpoint {
  kind: "genesis" | "engine";
  engineKind: "low-level" | "agent-harness";
  adapterAbiVersion: number;
  checkpointSchemaVersion: number;
  runtimeRevisionDigest: string;
  sessionId: string;
  turnId: string;

  checkpointSequence: number;        // genesis는 0, engine은 직전 + 1
  predecessorDigest: string | null;  // genesis는 null, engine은 필수

  payloadEncoding: "protobuf" | "canonical-cbor" | "opaque-v1";
  payload: Uint8Array;               // engine-opaque bytes
  payloadDigest: string;
}
```

- payload는 engine-opaque지만 envelope(위 필드)은 플랫폼이 소유한다. payload는 encoding과 digest를 가진 bytes이며 임의의 class instance가 아니다.
- accept된 turn은 항상 플랫폼이 만든 genesis checkpoint(`checkpointSequence = 0`, `predecessorDigest = null`)를 받는다. genesis는 turn admission과 같은 transaction으로 commit한다.
- engine checkpoint는 `checkpointSequence`를 정확히 1 증가시키고 `predecessorDigest`로 직전 checkpoint의 digest를 가리키며 session, turn, runtime revision, adapter ABI, schema version에 결속된다. 하나라도 어긋나면 commit을 거부한다.
- Session DO는 checkpoint를 turn state 전이와 같은 transaction으로 저장한다.
- step 시 envelope의 `runtimeRevisionDigest`/`adapterAbiVersion`/`checkpointSchemaVersion`이 현재 active runtime identity와 호환되지 않으면 step을 거부하고 turn을 `failed`로 전이한다. Runtime 전환은 turn 경계에서만 일어나므로(§12.3) 정상 경로에서는 발생하지 않는다.
- `checkpointSchemaVersion` 변경은 adapter ABI 변경으로 취급하며 §50.3 compatibility gate 대상이다.

#### 9.2.3 병렬 tool call의 직렬화

v0.3의 durable 실행 모델은 turn당 **한 시점에 최대 하나의 in-flight external effect**만 허용한다(§15.3, §35).

- model 응답이 복수 tool call을 포함하면 adapter는 model이 제시한 순서대로 결정적으로 직렬화하여 step마다 하나씩 `effect_request`로 반환한다. 대기 중인 tool call 목록은 checkpoint의 일부로 durable하게 유지한다.
- 각 tool 결과가 settle된 뒤에만 다음 `effect_request`가 admission된다.
- hook이나 tool handler 안의 연쇄 호출(composite operation)도 같은 규칙을 따른다. composite tool은 checkpoint된 논리 흐름이며 step마다 child effect 하나 또는 최종 결과를 반환한다. child effect는 안정적인 parent operation ID와 ordinal을 가지며, crash 후 같은 checkpoint에서 다시 step하면 같은 parent operation ID와 ordinal의 effect를 다시 요청한다. external effect는 다른 raw broker를 재귀 호출할 수 없다. native command가 내부에서 network나 filesystem side effect를 숨길 수 있으면 그 command 전체가 leaf effect 하나이고, manifest replay policy가 그 위험 전체를 덮는다([ADR-004]).
- Model Gateway는 provider 응답의 tool call 순서를 보존해야 하며, 순서 정보가 없는 provider 형식에는 안정 정렬 규칙을 적용해 정규화한다.
- 병렬 effect 실행은 복수 active effect, per-effect settlement, workspace write lease 상호작용을 정의하는 명시적 스펙 개정 없이 도입해서는 안 된다.

### 9.3 Worker Loader 경계

`agentd`는 Go host daemon으로 workerd process와 cgroup을 감독한다. Worker Loader API는 workerd 안의 trusted `SessionHost` Worker만 호출한다.

개념적 정의:

```ts
const worker = await env.LOADER.get(
  `pi/${sessionId}/${runtimeIdentityDigest}`,
  async () => ({
    compatibilityDate: runtime.workerd.compatibilityDate,
    compatibilityFlags: runtime.workerd.compatibilityFlags,

    limits: {
      cpuMs: policy.agentCpuMs,
      subRequests: policy.agentSubrequestLimit,
    },

    mainModule: "runtime/main.mjs",
    modules: moduleGraph,

    env: {
      STATE: stableStateBroker,
      WORKSPACE: stableWorkspaceBroker,
      MODEL: stableModelBroker,
      MCP: stableMcpBroker,
      EXECUTOR: stableExecutorBroker,
      ARTIFACTS: stableArtifactBroker,
      EVENTS: stableEventBroker,
    },

    globalOutbound: null,
  }),
);
```

Worker Loader가 노출하는 resource limit과 별개로, `agentd`는 workerd process 전체를 cgroup으로 제한해야 한다. per-isolate memory hard limit을 전제로 설계해서는 안 된다.

**현재 구현 상태:** `SessionHost`는 `limits.cpuMs`와 `subRequests`를 검증한 뒤 Worker Loader에 그대로 전달한다. 그러나 release pin된 stock `workerd 1.20260825.1`은 Dynamic Worker의 `limits.cpuMs`를 parse만 하고 강제하지 않는다. Unit 10 qualification에서 runaway Worker는 이 limit으로 중단되지 않았다. 따라서 현재 `cpuMs`를 CPU 자원 경계나 보안 경계로 간주해서는 안 된다. 현재 인증된 CPU 경계는 workerd shard cgroup의 `cpu.max` throttling과 supervisor의 whole-shard kill/recycle이다(§53.3, `docs/unit10-operator.md`). 또한 이 pin에서는 도달 가능한 in-isolate fault가 Worker Loader isolate를 파괴하지 않으므로, per-isolate fault 뒤 Dynamic Worker 재구성(`workerd.dynamic-worker-reconstruction`)은 `cpuMs`와 별개로 기록된 `FAIL`로 남는다. per-isolate limit을 강제하는 workerd로 re-pin하거나 rebuild하기 전까지 이 상태가 유지된다.

### 9.4 Turn Authority 주입

Worker `env`에는 15분 후 만료되는 bearer token을 고정 주입하지 않는다. `env`에는 stable broker stub만 존재한다.

turn admission 시 Session DO가 opaque `TurnAuthority`를 발급한다. SessionHost는 이를 받아 engine-step grant와 함께 AgentEngine 호출 context에 전달할 뿐이며, authority를 생성하거나 갱신할 수 없다. 갱신도 Session DO가 수행한다(§29.7). claims 스키마는 §29.2 하나만 정의한다.

Extension과 SessionHost는 raw claims를 읽거나 수정할 수 없어야 한다. Broker는 각 호출에서 현재 generation, digest, 만료 시각을 확인한다(§29.3).

### 9.5 Pi Worker는 authoritative state가 아니다

Pi Worker는 언제든 종료되거나 다른 `agentd`에서 다시 만들어질 수 있어야 한다.

다음 정보는 Pi Worker에만 존재해서는 안 된다.

- 대화 기록
- turn durable program counter
- effect intent/settlement
- 현재 runtime pointer
- 선택 extension과 configuration digest
- extension persistent state
- workspace 파일
- 실행 backend 선택
- `policySnapshotDigest`, `authorizationGeneration`, `emergencyOverlayDigest`
- 완료된 tool invocation 결과

### 9.6 Worker cold start

```text
1. Session DO에서 active Runtime Revision과 placement generation 조회
2. Runtime Revision digest 검증
3. Agent Bundle 및 module graph digest 검증
4. Pi runtime 초기화
5. extension modules 로드
6. hook graph 결정 및 freeze
7. versioned extension persistent state 연결
8. Session DO에서 현재 turn/effect state 조회
9. Session DO가 발급한 현재 turn의 TurnAuthority 수신 (SessionHost는 authority를 만들거나 갱신하지 않는다, §9.4)
10. 진행 중인 turn이 있으면 engine-step grant를 받아 committed checkpoint에서 다음 step 수행 (§9.2.1)
```

cold start는 extension `shutdown()`이 이전 Worker에서 실행되었다고 가정해서는 안 된다.

## 10. Pi 호환 범위

기존 Pi coding-agent 전체 CLI를 workerd에서 그대로 실행하는 것을 요구하지 않는다.

Pi의 전체 coding-agent 환경에는 파일시스템, 프로세스, TUI, Node.js 실행 환경을 전제로 하는 부분이 있을 수 있다. 플랫폼은 필요한 agent-core subset만 사용하고 직접적인 host 권한을 제공하지 않는다.

초기 구현:

```text
Pi low-level agent core / loop
    +
platform AgentEngine adapter
    +
restricted extension API
```

### 10.1 지원 extension 등급

| 등급 | 설명 | 지원 |
|---|---|---|
| `worker` | 순수 JS/Wasm, platform API만 사용 | 완전 지원 |
| `pi-server` | Pi lifecycle hook과 platform tool API 사용 | 완전 지원 |
| `node-compatible` | 검증된 제한적 compatibility layer 사용 | 조건부 지원 |
| `legacy-node` | 직접 fs, child_process, TUI 사용 | 재작성 또는 native-sidecar adapter 필요 |
| `native-sidecar` | 별도 binary 또는 stdio MCP 필요 | NsJail/Docker/Firecracker에서 실행 |

### 10.2 금지 API

Pi Worker 내부 extension은 다음 기능을 직접 사용해서는 안 된다.

- `child_process`
- host 파일시스템 접근
- 임의 TCP/UDP socket
- Docker socket
- NsJail launcher/control privilege
- `/dev/kvm`
- 임의 환경 변수 열람
- 동적 native addon
- 사용자 지정 바이너리 로드
- 임의 경로의 extension import
- 다른 session RPC endpoint 직접 접근

대신 다음 platform API를 사용한다.

```ts
ctx.workspace.readFile(path)
ctx.workspace.writeFile(path, data)
ctx.executor.spawn(request)
ctx.mcp.call(server, tool, input)
ctx.model.complete(request)
ctx.secrets.use(handle, request)
ctx.artifacts.create(data)
```

### 10.3 Hermetic bundle 조건

Extension bundle 생성은 단순 static import scan이 아니라 다음 pipeline을 거쳐야 한다.

```text
source
→ lockfile/dependency resolve
→ allowed module graph
→ dynamic import validation
→ forbidden builtin/native addon rejection
→ deterministic bundle
→ SBOM
→ digest
→ signature
```

`globalOutbound=null` acceptance test는 `fetch()`만이 아니라 WebSocket 및 raw socket 계열 API도 함께 검사해야 한다.

## 11. Extension lifecycle

### 11.1 Platform Extension API

플랫폼은 다음 lifecycle을 제공한다.

```ts
interface PiPlatformExtension {
  initialize?(ctx: ExtensionContext): Promise<void>;

  beforeAgentStart?(event: AgentStartEvent): Promise<void>;
  beforeTurn?(event: TurnEvent): Promise<void>;

  beforeModelRequest?(
    event: ModelRequestEvent,
  ): Promise<ModelRequestPatch | void>;

  afterModelResponse?(
    event: ModelResponseEvent,
  ): Promise<ModelResponsePatch | void>;

  beforeToolCall?(
    event: ToolCallEvent,
  ): Promise<ToolCallPatch | void>;

  afterToolCall?(
    event: ToolResultEvent,
  ): Promise<ToolResultPatch | void>;

  afterTurn?(event: TurnCompletedEvent): Promise<void>;

  /** Optional cold-start optimization only. Not durable authority. */
  snapshot?(): Promise<SerializableState | void>;

  /** Best-effort only. Must not be required for correctness. */
  shutdown?(): Promise<void>;
}
```

### 11.2 Lifecycle replay contract

Extension은 다음 실행 semantics를 MUST 받아들여야 한다.

- `initialize()`는 같은 session/runtime revision에서 여러 번 실행될 수 있다.
- Worker crash/eviction 후 hook은 durable settlement 이전이라면 다시 실행될 수 있다.
- `shutdown()`은 crash, OOM, kill에서 호출되지 않을 수 있다.
- correctness에 필요한 state는 ExtensionState API에 저장해야 한다.
- hook 내부에서 직접 외부 side effect를 수행해서는 안 된다.
- 외부 side effect가 필요하면 broker/tool effect protocol을 사용해야 한다.

### 11.3 Hook graph와 순서

Hook 순서는 다음 순서로 결정한다.

1. manifest의 `priority`
2. extension ID 오름차순
3. registration index

동일 Agent Bundle과 Runtime Revision은 항상 같은 hook 순서를 가져야 한다. initialization 완료 후 hook registry는 freeze해야 한다.

### 11.4 Hook patch 합성

여러 extension이 동일 event를 patch할 때 다음 pipeline을 사용한다.

```text
platform pre-policy
      ↓
ordered extension transforms
      ↓
structural validation
      ↓
platform post-policy / clamp
      ↓
Broker authorization
```

규칙:

- 각 patch는 이전 결과를 입력으로 순서대로 적용한다.
- 같은 scalar field는 기본적으로 deterministic last-writer-wins다.
- `sessionId`, `workspaceId`, `turnId`, authority, backend identity 등 security field는 extension patch 대상이 아니다.
- tool 이름/arguments가 변경되면 변경된 최종 값에 대해 permission을 다시 검사한다.
- extension이 network/resource/security policy를 완화할 수 없어야 한다.
- manifest는 patch 가능한 field를 hook type별로 제한할 수 있다.

### 11.5 Extension 간 간섭

같은 session에 로드된 extension들은 하나의 trust bundle로 취급한다.

악성 extension은 같은 세션 안에서 다음을 할 수 있다고 가정한다.

- prompt 변경
- tool call 변경
- 다른 extension hook 방해
- 응답 조작

하지만 다음은 할 수 없어야 한다.

- 다른 session의 Pi state 접근
- 다른 tenant의 workspace 접근
- current TurnAuthority 없이 broker 호출
- capability 없이 native process 실행
- 허가되지 않은 MCP 호출
- 허가되지 않은 network egress
- 플랫폼 secret 원문 열람

### 11.6 Hook 실패 정책

| 상황 | 처리 |
|---|---|
| extension 초기화 실패 | candidate Worker/session 시작 실패 |
| hook timeout | 현재 turn 실패 또는 manifest가 허용한 optional hook만 skip |
| hook 예외 | 현재 turn 실패 |
| optional telemetry hook 실패 | 로그 후 계속 |
| `snapshot()` 실패 | 경고 후 clean reconstruction 가능; runtime activation 자체를 영구 차단하지 않음 |
| `shutdown()` 실패/미실행 | 강제 종료 가능; correctness에 영향 없어야 함 |
| tool 이름 충돌 | Runtime Revision 생성 실패 |
| persistent state migration 실패 | candidate revision activation 중단, old revision 유지 |

### 11.7 Persistent state migration

`snapshot()`과 schema migration을 혼동해서는 안 된다.

```text
ExtensionState namespace
=
tenant / scope / extensionId / schemaVersion / stateGeneration
```

Runtime Revision 변경 중 schema가 바뀌면 copy-on-write migration을 수행한다. migration이 성공한 후에만 candidate Runtime Revision을 activate한다.

Migration 경로 규칙:

- `migrationsFrom`에 현재 schemaVersion으로의 직접 migration이 있으면 그것을 사용한다.
- 직접 경로가 없고 인접 버전 migration들이 모두 선언되어 있으면 순차 체인(v1→v2→v3)을 copy-on-write로 적용할 수 있다.
- 체인이 불완전하면 candidate activation은 실패하고 old revision을 유지한다.

## 12. Runtime Revision

Extension 선택, 설정, workerd compatibility, Pi adapter ABI가 변경되어도 실행 중 Worker를 직접 수정하지 않는다.

### 12.1 Runtime Revision 내용

Runtime Revision은 불변이며 최소 다음 정보를 포함한다.

```yaml
runtimeRevision:
  id: rev_00043
  digest: sha256:...

  workerd:
    binaryDigest: sha256:...
    compatibilityDate: "2026-08-01"
    compatibilityFlags: []
    loaderAbiVersion: 1

  pi:
    packageDigest: sha256:...
    adapterAbiVersion: 1
    agentEngine: low-level

  agentBundleDigest: sha256:...

  extensions:
    - id: official/pdf
      version: 1.4.2
      digest: sha256:...

  configurationDigest: sha256:...
  executionEnvironmentRequirementDigest: sha256:...
  policySnapshotDigest: sha256:...
```

Runtime Revision은 불변 `policySnapshotDigest`만 담는다. 즉시 회전해야 하는 `authorizationGeneration`과 `emergencyOverlayDigest`는 Runtime Revision이 아니라 Session state에 둔다(§15.2, §29.4, [ADR-008]).

Worker Loader cache identity는 `id`가 아니라 digest/ABI/compatibility를 포함한 runtime identity digest에서 계산한다.

### 12.2 Runtime Pointer

Session DO는 다음 pointer를 가진다.

```ts
interface RuntimePointer {
  activeRevision: string;
  candidateRevision?: string;
  previousRevision?: string;
  switchGeneration: number;
}
```

### 12.3 Staged activation

교체 절차:

```text
1. 새 설정 검증
2. extension dependency와 native package requirements resolve
3. 새 Agent Bundle 생성
4. Runtime Revision digest 계산
5. candidate extension-state namespace/migration 준비
6. candidate revision 기록
7. candidate Worker를 제한된 staging authority로 생성
8. initialization + read-only health check
9. 현재 active turn 종료 대기
10. Session DO switch lease 획득
11. CAS(activeRevision = old → candidate, switchGeneration++)
12. 새 turn admission을 candidate로 전환
13. old Worker drain
14. previousRevision을 rollback window 동안 유지
15. 기간 종료 후 old ephemeral resources 제거
```

health check용 authority는 workspace write, native side effect, external message send와 같은 mutation을 허용해서는 안 된다.

### 12.4 Rollback

candidate activation 이후 초기 turn에서 치명적 runtime incompatibility가 감지되면 정책에 따라 previous revision으로 CAS rollback할 수 있다.

이미 외부 side effect가 발생한 turn 자체를 rollback해서는 안 된다. Runtime rollback은 **다음 turn의 runtime 선택**만 변경한다.

## 13. Extension Manifest

Extension manifest는 extension의 **요청과 기능 요구사항**을 표현한다. 신뢰 여부나 review 결과는 manifest 자체가 주장하지 않고 Registry의 signed assessment가 결정한다.

```yaml
apiVersion: pi.platform/v1alpha2
kind: Extension

metadata:
  id: official/pdf
  version: 1.4.2
  publisher: platform
  digest: sha256:0123456789abcdef...

runtime:
  compatibility: pi-server
  entry: dist/index.mjs
  piApiVersion: v1
  priority: 100

configuration:
  schema: schemas/config.schema.json
  defaults:
    outputFormat: pdf

hooks:
  - beforeAgentStart
  - beforeToolCall
  - afterToolCall

tools:
  - name: pdf.render
    inputSchema: schemas/render.input.json
    outputSchema: schemas/render.output.json
    replay:
      mode: idempotency-key

permissions:
  workspace:
    read: true
    write: true

  execution:
    required: true
    commands:
      - pandoc
      - libreoffice
    packages:
      - id: document-tools
        version: ">=3.2.0 <4.0.0"

  network:
    mode: none

  mcp:
    servers: []

  secrets: []

state:
  scope: workspace
  schemaVersion: 3
  migrationsFrom: [2]

execution:
  supportedBackends:
    - nsjail
    - docker
    - firecracker

security:
  requestedMinimumAgentIsolation:
    processScope: shared
    outerIsolation: none
```

### 13.1 Tool replay declaration

외부 effect를 일으킬 수 있는 tool은 replay mode를 MUST 선언한다.

```yaml
replay:
  mode: safe              # 재실행 안전
```

또는:

```yaml
replay:
  mode: idempotency-key   # invocationId를 외부 시스템이 dedup
```

```yaml
replay:
  mode: confirm           # uncertain recovery 시 사용자 확인 필요
```

```yaml
replay:
  mode: never             # uncertain recovery 시 재실행 금지
```

`safe`는 read/query처럼 동일 호출을 반복해도 side effect가 없는 경우에만 허용한다.

### 13.2 Registry Security Assessment

Registry가 별도 signed record를 저장한다.

```yaml
registryAssessment:
  extensionDigest: sha256:...
  trustClass: platform-reviewed
  assessedAt: "2026-08-22T00:00:00Z"
  assessorKeyId: platform-security-1

  minimumAgentIsolation:
    processScope: shared
    outerIsolation: none

  allowedExecutionBackends:
    - nsjail
    - docker
    - firecracker
```

최종 최소 격리는 manifest 요청과 Registry assessment와 관리자 policy의 **가장 강한 요구**를 사용한다.

### 13.3 Manifest 검증

설치 시 다음을 검증해야 한다.

- extension ID와 version 형식
- digest 일치
- hermetic module graph
- 허용되지 않은 import와 dynamic import
- Node builtin 사용
- native addon 사용
- JSON Schema 유효성
- 중복 tool 이름
- tool replay declaration
- 지원 backend
- native package requirement satisfiability
- 요구 capability
- dependency cycle
- bundle 서명
- Registry security assessment 서명
- 최대 bundle 크기

## 14. Extension 설치와 선택

### 14.1 Offline Registry

오프라인 Extension Registry는 다음 정보를 저장한다.

```text
Extension Registry
├── metadata
├── immutable bundles
├── signatures
├── SBOM
├── configuration schemas
├── native package requirements
├── signed security assessments
├── compatibility information
└── environment-resolution metadata
```

### 14.2 Bundle installation pipeline

```text
extension package
   │
   ├── signature verify
   ├── digest verify
   ├── dependency lock verify
   ├── module graph compile
   ├── forbidden API scan
   ├── deterministic bundle
   ├── SBOM registration
   └── security assessment lookup
        │
        ▼
immutable installed extension revision
```

운영 중 session 생성 시 npm/PyPI/internet resolution을 수행해서는 안 된다.

### 14.3 사용자 설정

```yaml
userDefaults:
  extensions:
    - id: official/pdf
      version: 1.4.2

    - id: company/internal-tools
      version: 3.1.0

  extensionConfig:
    official/pdf:
      outputFormat: pdf
```

Session 생성 시 사용자 설정을 그대로 참조하지 않고 snapshot하여 Runtime Revision에 포함한다.

```text
User configuration
       │
       ▼
Session Runtime Revision
       │
       └── immutable snapshot
```

따라서 사용자의 기본 설정을 변경해도 이미 진행 중인 session은 자동으로 변경되지 않는다.

### 14.4 Native requirement resolution

선택된 모든 extension의 `permissions.execution.packages`를 합쳐 하나의 `ExecutionEnvironmentRevision`을 resolve한다.

```text
Extension A: python-runtime >=3.13
Extension B: document-tools 3.x
Extension C: ffmpeg 8.x
                 │
                 ▼
Execution Environment Resolver
                 │
                 ▼
env_standard_2026_08 / sha256:...
```

요구사항이 충돌하거나 허용된 prebuilt environment가 없으면 Runtime Revision 생성 단계에서 실패한다.

초기 버전은 동적 image composition 대신 curated prebuilt environment를 사용한다.

```text
minimal-v1
python-v1
document-tools-v1
browser-v1
full-standard-v1
```

## 15. celld State Plane

celld는 신뢰된 플랫폼 state code만 실행한다.

```text
celld
├── User DO
├── Session DO
├── Workspace DO
├── ExtensionState DO
├── CapabilityGeneration DO
└── Audit DO
```

celld는 사용자 extension이나 Pi를 실행하는 hostile-code sandbox로 사용하지 않는다. celld의 object-store credential과 internal/operator interface는 admin 권한으로 취급한다.

### 15.1 User DO

```ts
interface UserState {
  userId: string;
  tenantId: string;

  defaultExtensions: ExtensionSelection[];
  defaultExecutionBackend: "nsjail" | "docker" | "firecracker" | "unkernel" | "gvisor" | "kata";
  preferredAgentIsolation?: AgentIsolationPolicy;

  modelConfiguration: ModelConfiguration;
  mcpConfiguration: McpConfigurationRef[];

  quotaProfile: string;
  revision: number;
}
```

### 15.2 Session DO — 단일 durable state machine

Session DO는 conversation, turn, effect, runtime pointer의 권위 있는 상태를 보유한다.

```ts
interface SessionState {
  sessionId: string;
  tenantId: string;
  userId: string;
  workspaceId: string;

  runtime: RuntimePointer;
  executionBackend: "nsjail" | "docker" | "firecracker" | "unkernel" | "gvisor" | "kata";
  executionEnvironmentRevision: string;
  agentIsolation: AgentIsolationPolicy;

  status:
    | "created"
    | "starting"
    | "ready"
    | "running"
    | "interrupted"
    | "failed"
    | "closed";

  eventSequence: number;
  activeTurn?: TurnState;
  latestSettledTurn?: string;

  placementGeneration: number;
  sandboxGeneration: number;
  policySnapshotDigest: string;      // active Runtime Revision의 불변 policy snapshot
  authorizationGeneration: number;   // 즉시 회전하는 fencing 축(§29.4)
  emergencyOverlayDigest: string;    // 현재 emergency overlay
}
```

Session DO 책임:

- 순차적인 turn admission
- active turn lease/fencing
- conversation entry/event 저장
- turn durable program counter
- effect prepare/settlement
- runtime pointer와 switch generation
- abort 상태
- agentd placement generation
- API idempotency record
- SSE durable event cursor

#### 15.2.1 Session hot state와 history archive

Session DO hot state는 command마다 decode·검증하는 하나의 host record이므로 session의 수명에 따라 자라서는 안 된다. reference state app은 고정 window 밖의 record를 cell별 인증된 history archive로 옮긴다. archive는 anchor가 hot state에 포함된 authenticated index이며 state와 같은 storage transaction으로 기록한다. 어떤 record도 삭제하지 않는다. Workspace DO의 같은 규칙은 §18.3에 있다.

Hot window(reference state app):

<!-- spec:session-hot-windows:begin -->
| Hot record | Window |
|---|---|
| command receipt | 32개 |
| broker receipt | 32개 |
| public(durable) event | 32개 |
| terminal turn | 8개 |
| effect | 8개 |
<!-- spec:session-hot-windows:end -->

- 한 command가 archive로 옮기는 record는 최대 16개다. 그보다 큰 backlog는 이후 command가 차례로 비운다.
- effect는 그 settlement를 engine checkpoint 또는 abort가 소비한 뒤에만 archive한다. hot에 남은 public event나 dispatch start claim receipt가 가리키는 effect는 hot에 남는다.
- terminal turn은 그 turn을 가리키는 effect와 public event가 모두 hot에서 나간 뒤에 archive하며, admission receipt도 함께 옮긴다. active turn과 queued turn은 archive하지 않는다.
- archive된 command, broker 연산, turn admission의 재시도는 hot record와 같이 원래 receipt를 replay한다. archive된 turn ID와 종결된 attempt의 start claim(§35.7)은 계속 재사용을 막는다. history가 hot state에서 나간 뒤에는 인증된 lookup 없이 "기록 없음"으로 판정하지 않으며, lookup이 빠진 command는 `FAILED_PRECONDITION`으로 거부한다.
- archive된 public event는 sequence 순서의 16개 단위 page로 저장한다. event replay는 cursor가 hot window보다 오래되어도 archive page와 hot record를 이어서 빠짐없이 반환한다. 한 번의 read는 최대 256개 event를 반환하고, head보다 앞선 cursor는 `INVALID_ARGUMENT`다.
- reference state app은 public event를 경과 시간으로 제거하지 않는다. `api.durableEventRetention`(§45)은 parser가 검증하지만 현재 이 값을 읽는 component는 없다.

크기 한도(reference state app):

| 항목 | 한도 |
|---|---|
| Session hot state | canonical CBOR 3 MiB, 99,936 item |
| command 하나 | canonical CBOR 8 MiB |
| protocol value 하나(turn 입력, checkpoint payload, effect request·result 등) | canonical CBOR 1 MiB. payload body는 hot state 밖의 blob으로 externalize하며 같은 한도를 따른다 |

state app은 아직 끝나지 않은 일을 기록할 용량을 예약한다. pending turn은 abort 요청과 terminal 완료를, 진행 중인 effect는 dispatch·start claim·external commit·settlement를, 발급된 engine-step grant와 재시도 preparation은 그 다음 전이를 위해 단위(16 KiB, 1,024 item)를 예약한다. command를 적용한 state가 모든 미결 예약과 함께 hot state 한도 안에 들어가지 않으면 그 command를 `FAILED_PRECONDITION`으로 거부한다. 따라서 일반 admission이 한도에 닿아도 abort, claim, settlement는 commit할 수 있다. abort가 요청되지 않은 active turn이 있으면, turn을 queue에 넣는 admission은 그 active turn의 다음 engine-step grant, effect, history window 증가를 위해 8단위(`SESSION_ACTIVE_TURN_PROGRESS_RESERVE_UNITS`)를 더 남겨야 하며, 남지 않으면 `FAILED_PRECONDITION`으로 거부한다. queue가 차도 active turn은 끝까지 진행할 수 있다.

### 15.3 Turn State

Turn status와 effect state는 서로 독립된 축이다([ADR-003]). turn status는 turn의 admission과 종결만 나타내고, turn 안의 진행 위치는 committed checkpoint(§9.2.2)와 active effect의 state(§15.4)로 나타낸다. 두 축을 섞은 단일 enum을 두지 않는다.

```ts
interface TurnState {
  turnId: string;
  sequence: number;
  enqueueSequence: number;      // Session DO가 할당하는 단조 증가 FIFO 순번(§34.1)
  status:
    | "queued"
    | "active"
    | "needs_confirmation"
    | "completed"
    | "failed"
    | "aborted";

  lease: TurnLease;
  activeEffectId?: string;
  checkpoint: AgentCheckpoint;
  abortRequested: boolean;
}
```

`completed`, `failed`, `aborted`만 terminal이다. `needs_confirmation`은 terminal이 아니며, 해소될 때까지 그 turn이 session의 유일한 active turn으로 남아 이후 turn의 activation을 막는다.

Turn status 전이:

| 현재 | 다음 | 조건 |
|---|---|---|
| (admission) | `active` | active turn이 없고 queue가 비어 있음. genesis checkpoint와 같은 transaction으로 commit |
| (admission) | `queued` | active turn 또는 앞선 queued turn이 있음 |
| `queued` | `active` | FIFO head이고 active turn이 없음 |
| `queued` | `aborted` | head 처리 시점에 취소됐거나(§34.4), trusted turn lease policy가 없을 때 admission lease가 activation 전에 만료됨(§34). 같은 transaction에서 건너뛰고 다음 head를 평가 |
| `active` | `completed` | `turn_complete` boundary commit. active effect 없음 |
| `active` | `failed` | `turn_error` boundary commit, 또는 checkpoint 호환성 실패(§9.2.2) |
| `active` | `needs_confirmation` | active effect가 `blocked`로 전이(§15.4) |
| `needs_confirmation` | `active` | blocked effect가 명시적 confirmed retry, 외부 증거, abandon 중 하나로 해소 |
| `active`, `needs_confirmation` | `aborted` | abort가 요청됐고 active effect가 없거나 `settled`이며 그 settlement를 abort가 소비 |

terminal status에서 다른 status로 가는 전이는 없다.

reference state app은 turn record에 위 필드 외에 두 값을 둔다: trusted turn lease policy 아래에서 active가 된 turn의 wall-clock deadline(§34)과, 취소된 queued turn의 취소 reason(§34.4). 두 값은 현재 `TurnState` wire message에는 없다.

TurnState 불변식:

- `activeEffectId`는 최대 하나다. 하나의 turn에서 external effect는 한 시점에 최대 하나만 `prepared`와 `settled` 사이 상태에 있을 수 있다(순차 effect 불변식). `settled`가 된 effect도 engine checkpoint 또는 abort가 그 settlement를 소비할 때까지 `activeEffectId`를 점유한다.
- model 응답이 복수 tool call을 포함하면 §9.2.3의 규칙으로 직렬화하며, 대기 목록은 checkpoint에 durable하게 저장된다.
- 병렬 effect가 필요해지는 경우 이 불변식과 §18의 write lease 모델을 함께 개정해야 한다.

### 15.4 Effect Record

모델 호출, native tool, Workspace mutation, MCP side effect는 모두 동일한 durable effect model을 사용한다.

```ts
interface EffectRecord {
  tenantId: string;
  userId: string;
  sessionId: string;
  turnId: string;
  effectId: string;
  invocationId: string;

  service:
    | "model"
    | "workspace"
    | "executor"
    | "mcp"
    | "artifact"
    | "external-tool";

  operation: string;
  parentOperationId?: string;   // composite operation의 child effect(§9.2.3)
  ordinal?: number;

  state:
    | "prepared"
    | "dispatched"
    | "externally_committed"
    | "blocked"
    | "settled";

  replayPolicy: "safe" | "idempotency-key" | "never" | "confirm";
  requestDigest: string;
  dispatchAttempt: number;      // dispatch permit을 발급할 때마다 1 증가

  turnLeaseGeneration: number;
  placementGeneration: number;
  sandboxGeneration: number;
  authorizationGeneration: number;
  deadline: number;             // 현재 attempt의 dispatch permit admission deadline

  resultRef?: string;
  externalCommitId?: string;
  providerRequestId?: string;
}
```

`unknown`과 `needs_confirmation`은 effect state가 아니다. `dispatched` 자체가 "외부 I/O가 일어났을 수도 있다"를 뜻하며, 결과를 확정할 수 없는 경우는 replay policy에 따라 재시도, `blocked`, 또는 `interrupted_unknown` settlement로 처리한다(§35.7). settlement 종류는 `success`, `error`, `interrupted_unknown`, `abandoned`다.

tool effect의 settlement가 `success`가 아니면 Pi adapter는 turn을 끝내지 않는다. 해당 tool call의 결과를 `isError: true`인 tool result로 모델에 전달하고, 같은 batch에서 아직 dispatch하지 않은 tool call은 dispatch하지 않은 채 "실행되지 않음" tool result(`isError: true`)로 채운 뒤 다음 model request로 진행한다. model effect의 settlement가 `success`가 아니면 turn은 terminal error로 끝난다.

Effect state 전이:

| 현재 | 다음 | 조건 |
|---|---|---|
| (engine) | `prepared` | `effect_request` boundary commit(§9.2.1). preparation permit 발급. 외부 I/O 권한 없음 |
| `prepared` | `dispatched` | Session DO가 generation을 검증하고 다음 `dispatchAttempt`를 기록한 뒤 durable barrier를 지나 dispatch permit을 발급(§35.1.1) |
| `prepared` | `settled` | dispatch 전 validation 실패, 취소, abort. dispatch permit이 존재한 적이 없으므로 `success`는 불가 |
| `dispatched` | `externally_committed` | 외부 ledger의 `committed` fact 또는 provider commit 확인 |
| `dispatched` | `settled` | dispatch한 broker가 결과를 받음, 외부 ledger의 `failed` fact, 또는 복구 결정의 `interrupted_unknown`(§35.7) |
| `dispatched` | `dispatched`(attempt + 1) | `safe`/`idempotency-key` effect의 재시도 예약. invocation ID와 request digest는 유지 |
| `dispatched` | `blocked` | `confirm` effect의 결과를 확정할 수 없음. turn은 `needs_confirmation` |
| `blocked` | `dispatched`(attempt + 1) | 명시적 user confirmation 뒤의 retry만. abort가 요청된 turn에서는 불가 |
| `blocked` | `externally_committed` | 외부 commit 증거 제출 |
| `blocked` | `settled` | 명시적 abandon 또는 abort(`abandoned`) |
| `externally_committed` | `settled` | settlement 기록. 외부 effect를 다시 실행하지 않음 |

`settled`에서 다른 state로 가는 전이는 없다. 하나의 Session DO transaction은 settlement 소비, 다음 checkpoint commit, 이전 active effect 해제, 그리고 선택적으로 다음 effect 준비를 함께 기록한다(§9.2.1).

`safe`와 `idempotency-key` 재시도는 invocation ID를 유지하고 dispatch attempt만 증가시킨다. `never` effect는 자동 replay 없이 `interrupted_unknown`으로 settle한다. `confirm` effect는 `blocked`가 되고 turn은 `needs_confirmation`으로 전이한다.

Session DO transaction과 외부 서비스 transaction은 하나의 distributed transaction으로 가정하지 않는다. 복구는 effect state와 외부 invocation ledger를 조회하여 명시적으로 수행한다.

Session DO의 durable single-start claim만 provider I/O를 시작할 수 있다(§35.1.2). broker는
fresh claim을 검증한 뒤에만 위조 불가능한 process-local claimed-start 값을 만들어
service adapter에 전달한다. Model/MCP/reference adapter의 subordinate ledger는
immutable provider command와 provider acceptance/terminal fact만 소유하며 Session의
effect phase, generation, retry 또는 settlement를 전이하는 두 번째 program counter가
되어서는 안 된다. `absent`와 `unknown`을 포함한 모든 ledger 응답은 tenant,
workspace, effect, invocation, request digest, service, operation, dispatch attempt,
platform request ID 및 provider route를 완전히 반복해야 한다.

### 15.5 Workspace DO

Workspace DO는 authoritative VFS metadata와 revision state를 가진다.

```text
Workspace DO
├── directory/file metadata
├── blob digest references
├── revisions / root tree digest
├── mutation journal
├── active write lease
├── invocation ledger
├── snapshots
└── ACL / quota metadata
```

큰 file content는 Workspace DO SQLite에 직접 저장하지 않고 content-addressed Workspace Blob Store에 저장한다.

### 15.6 ExtensionState DO

```text
ExtensionState key
=
tenant / scope / extensionId / schemaVersion / stateGeneration
```

지원 scope:

- `user`
- `workspace`
- `session`

Extension JavaScript 전역 변수는 ephemeral state다. 재시작 후 유지해야 하는 값만 ExtensionState API를 통해 저장한다.

User, ExtensionState, CapabilityGeneration DO는 command 멱등 receipt를 최근 256개(현재 `eventSequence`에서 끝나는 window)만 보관한다. CapabilityGeneration의 rotation history도 같은 window를 쓴다. 따라서 state는 command 수에 따라 자라지 않는다. receipt가 window 밖에 있었을 command(`expectedRevision`이 window 시작보다 앞선 command)의 재시도는 commit 여부를 더 이상 답할 수 없으므로 Audit의 prune된 command와 같이 `FAILED_PRECONDITION`으로 거부한다. window 도입 전에 저장된, 모든 receipt를 가진 state는 그대로 load되고 다음 command에서 window로 줄어든다.

### 15.7 ACL과 quota

최소 role:

- `platform-admin`
- `tenant-admin`
- `workspace-owner`
- `workspace-member`
- `user`

모든 resource lookup은 object ID만으로 권한이 성립하지 않는다. tenant membership과 ACL을 검증해야 한다.

Quota는 최소 다음 단위로 설정 가능해야 한다.

- session 수
- workspace/blob 용량
- artifact 용량
- active sandbox 수
- CPU/memory resource profile
- model token/cost budget

### 15.8 celld 요구 보장 계약

본 스펙의 durable correctness는 celld가 다음을 보장한다는 전제 위에 있다. 이 계약은 celld upgrade마다 conformance로 재검증해야 하며(§A.4), 충족되지 않으면 state plane을 시작해서는 안 된다.

MUST:

- **object당 단일 writer.** 하나의 DO instance만 해당 object storage에 쓸 수 있고, 소유권 이전 후 이전 instance의 늦은 write는 거부된다.
- **transaction 원자성과 내구성.** storage transaction commit이 성공으로 응답되면 그 내용은 process crash/재시작 이후에도 관찰되어야 한다. commit 응답 전에 local durability(fsync 또는 동등 보장)가 성립해야 한다.
- **commit-before-dispatch 순서.** 플랫폼 코드가 commit 완료를 명시적으로 확인한 뒤에만 외부 dispatch를 진행할 수 있어야 한다. write coalescing/지연 flush를 사용하는 runtime은 명시적 durability barrier API를 제공해야 한다.
- **read-your-writes.** 동일 object의 후속 read는 이전 commit을 관찰한다.

Object store 복제(해당 구성에서):

- celld local durable state와 object store 복제본 사이 RPO 상한을 설정할 수 있어야 하며, reference 기본값은 5분 이하로 한다.
- host local disk 유실 시 object store 복제본으로 복구하고, 복구 지점 이후의 turn/effect는 §49 recovery protocol로 정리한다. uncertain effect는 replay policy를 따른다.
- 복구 지점 손실 가능 구간이 존재했음을 audit에 기록한다.

백업 목표:

- reference deployment는 백업 RPO ≤ 24h(기본 daily), 복구 리허설 기준 RTO ≤ 4h를 목표로 하며, 값은 설정으로 조정한다(Phase 2 backup/restore drill로 검증).
- 백업은 celld state와 object store를 GC grace를 고려한 일관 절차로 캡처한다. `workspaceBlobGcGrace`는 백업 주기 이상이어야 한다.

## 16. Object Store

celld state, workspace blob, artifact, immutable bundle은 validated object store에 저장한다.

```text
Object Store
├── pi-celld-state
├── pi-workspace-blobs
├── pi-artifacts
├── pi-extension-bundles
├── pi-runtime-bundles
├── pi-execution-environments
└── pi-backups
```

reference air-gap bundle은 release마다 라이선스와 운영 특성을 검증한 특정 object store 구현 하나를 pin하여 포함한다. 플랫폼 계약은 구현 이름이 아니라 §16.1의 CAS conformance이며, 이를 통과하는 다른 S3-호환 구현으로 교체할 수 있다.

### 16.1 Celld bucket 요구사항

celld용 object store는 단순한 S3 API 지원만으로 충분하지 않다. conditional write와 ETag 기반 compare-and-swap 동작을 실제 end-to-end test로 검증해야 한다.

설치 시 MUST 수행:

```text
1. object 생성
2. ETag 획득
3. 올바른 If-Match 조건부 갱신
4. 잘못된 ETag 갱신 실패 확인
5. If-None-Match 충돌 확인
6. read-after-write 확인
7. concurrent CAS winner가 하나인지 확인
8. restart 이후 지속성 확인
```

이 테스트를 통과하지 못하면 celld를 시작해서는 안 된다.

### 16.2 Workspace Blob Store

Workspace file content는 content-addressed object로 저장한다.

```text
sha256(file bytes)
       │
       ▼
pi-workspace-blobs/sha256/ab/cd/...
```

Workspace DO revision은 path와 metadata, blob digest를 참조한다. 동일한 content는 tenant 정책이 허용하는 범위에서 deduplicate할 수 있다.

cross-tenant deduplication은 side-channel과 삭제 semantics를 복잡하게 하므로 reference deployment에서는 tenant scope dedup을 권장한다.

### 16.3 Immutable bundle store

다음 artifact는 digest로 주소화하고 overwrite하지 않는다.

- extension bundle
- Pi runtime bundle
- Execution Environment rootfs/image metadata
- Firecracker kernel/rootfs
- seccomp profile
- SBOM

logical tag는 immutable digest를 가리키는 signed metadata일 뿐이다.

### 16.4 Garbage Collection

GC는 단순한 reference count에만 의존하지 않고 mark-and-sweep를 지원해야 한다.

mark root:

- active/candidate/previous Runtime Revision
- Workspace의 최근 revision과 읽기용으로 고정된 snapshot(§18.3)
- live artifact reference와 settle된 effect의 `resultRef`
- 아직 정산되지 않은 blob upload reservation
- 완료되지 않은 protection permit(아래)
- installed Extension Revision
- installed Execution Environment Revision
- backup retention set

sweep 대상:

- unreferenced workspace blob
- expired artifact
- abandoned runtime bundle
- old environment rootfs/image
- orphan sandbox snapshot
- incomplete multipart upload

GC는 active revision이나 in-flight workspace commit이 참조하는 object를 삭제해서는 안 된다.

Workspace의 retained snapshot 집합은 현재 revision을 포함하는 연속 구간과 `pinnedSnapshots`의 합집합이다(§18.3). GC는 두 집합의 root와 그 root가 참조하는 객체 전체를 보존한다. 고정된 snapshot의 객체 목록은 인증된 archive에서 같은 `invocationId`의 ledger를 읽고 revision, root digest와 protection proof를 검증해 복원한다. 최초 revision 0은 root 자체만 참조한다. 참조가 누락되거나 일치하지 않으면 해당 mark를 완료로 처리할 수 없다.

생성 시각 기반 grace만으로는 이 요구를 충족할 수 없다. 오래되어 현재 참조가 없는 blob을 동시에 진행 중인 Workspace commit이 dedup으로 다시 참조하면, grace는 그 blob을 보호하지 못한다. 따라서 GC는 다음 guard 모델을 사용한다([ADR-007]).

#### 16.4.1 Guard record

모든 blob과 tree object는 tenant 범위의 guard record를 가진다.

```ts
interface ObjectGuard {
  tenantId: string;
  digest: string;
  generation: number;     // 모든 state 변경마다 증가
  incarnation: number;    // 물리 object를 새로 쓸 때마다 증가
  state: "live" | "candidate" | "deleting" | "deleted";
}
```

#### 16.4.2 Protect-before-reference

- 새 durable root(Workspace revision, artifact reference 등)가 digest를 참조하기 전에, writer는 guard에 대한 CAS로 protection permit을 얻어야 한다.
- Workspace transaction은 참조와 permit ID를 함께 commit한다. 참조 commit 없이 남은 permit은 crash 뒤 reconciler가 완료 또는 폐기한다. 대기 중인 permit을 경과한 wall-clock 시간만으로 제거해서는 안 된다.
- protection은 `candidate`를 `live`로 되돌린다. `deleting` 또는 `deleted` object의 protection은 `OBJECT_DELETING`으로 실패한다. caller는 immutable bytes를 복원하거나 다시 upload해 새 incarnation을 protect한 뒤에만 root commit을 재시도한다.

#### 16.4.3 Two-epoch 삭제

| 현재 | 다음 | 조건 |
|---|---|---|
| `live` | `candidate` | 완전한 root export를 가진 GC epoch에서 mark되지 않음 |
| `candidate` | `live` | 이후 epoch의 mark, protection 성공, 또는 같은 bytes의 upload 성공(중복 제거된 upload 포함). generation 증가, incarnation 유지 |
| `candidate` | `deleting` | 후보가 된 epoch보다 뒤의 epoch이고, 후보가 된 뒤 grace(최소 `workspaceBlobGcGrace`)가 지났고, 그 epoch의 두 번째 완전한 root export에서도 mark되지 않았으며, candidate generation에 대한 CAS가 성공 |
| `deleting` | `deleted` | 물리 삭제 완료 |
| `deleting` | `candidate` | 물리 삭제를 끝내지 못하고 deletion claim을 해제. generation과 incarnation 증가 |
| `deleted` | `live` | bytes를 다시 upload하고 새 incarnation을 protect |

- protection이 먼저 성공하면 deletion CAS가 실패한다. deletion이 먼저 성공하면 protection이 `OBJECT_DELETING`으로 실패한다. 두 경우 모두 커밋된 revision이 사라진 object를 가리키지 않는다.
- GC epoch는 단조 증가한다. root export가 실패하거나 불완전한 partition은 그 epoch에서 sweep하지 않는다.
- root export가 사용할 수 없는 object(guard가 없거나 `deleting` 또는 `deleted`)를 mark하면 그 tenant의 export는 guard와 어긋난 것이다. 그 tenant는 해당 epoch에서 sweep하지 않고 어긋난 digest를 보고한다. 다른 tenant의 sweep은 계속하며 epoch는 소비된다.

GC 실행 규칙:

- GC는 stop-the-world 없이 동작해야 한다. mark는 DO별 root set export(snapshot/cursor 기반의 일관 열거)를 수집해 수행한다.
- enumeration 중 새로 생긴 참조는 §16.4.2의 protection으로 보호한다. grace는 two-epoch 삭제의 추가 조건일 뿐 보호 수단이 아니다.
- 대규모 tenant에서는 mark를 tenant/파티션 단위 증분으로 수행할 수 있다.

## 17. Workspace Subsystem

### 17.1 기본 구조

Cloudflare Computer의 핵심 아이디어인 **durable authoritative filesystem + disposable execution projection**을 채택하되, upstream computerd를 core runtime dependency로 두지 않는다.

```text
Pi Worker
    │
    ▼
Workspace Broker
    │
    ├────────── direct file RPC ──────────┐
    │                                      │
    ▼                                      ▼
Workspace DO                         Workspace Blob Store
    │
    │ snapshot / delta / commit
    ▼
ExecutionProvider
    │
    ▼
Sandbox
└── sandboxd
    └── /workspace materialization
```

### 17.2 `sandboxd`

`sandboxd`는 Docker/Firecracker/NsJail에서 동일한 Go binary를 사용한다.

책임:

- one-time sandbox handshake
- sandbox identity를 command payload가 아니라 launch-time authority에서 고정
- workspace snapshot materialization
- process spawn / stdin / stdout / stderr / signal / wait
- process group kill
- final filesystem manifest 생성
- resource usage reporting
- workspace commit acknowledgment relay
- health reporting

`sandboxd`는 tenantId/workspaceId를 client가 임의 문자열로 지정하도록 하는 API를 제공해서는 안 된다.

통신:

| Backend | Control channel |
|---|---|
| NsJail | private Unix domain socket bind mount |
| Docker | private Unix domain socket bind mount |
| Firecracker | vsock |

### 17.3 Upstream computerd 정책

upstream `computerd`/FUSE integration은 향후 optional `WorkspaceProjectionProvider` 구현으로 실험할 수 있다. v0.3 core correctness는 `sandboxd + materialized manifest`만으로 성립해야 한다.

따라서 다음은 core non-goal이다.

- upstream computerd RPC protocol에 platform architecture를 고정
- FUSE가 없으면 workspace가 동작하지 않는 구조
- sandbox local VFS를 authoritative state로 취급

### 17.4 Workspace Tree Model

```ts
interface WorkspaceTreeEntry {
  path: string;
  type: "file" | "directory" | "symlink";
  mode: number;

  size?: number;
  contentDigest?: string;
  symlinkTarget?: string;
}

interface WorkspaceSnapshot {
  workspaceId: string;
  revision: number;
  rootDigest: string;
  entries: WorkspaceTreeEntry[];
}
```

MVP filesystem subset:

- regular file
- directory
- safe relative symlink
- executable bit

기본적으로 금지:

- device node
- FIFO
- Unix socket를 durable workspace entry로 commit
- absolute symlink
- workspace 밖으로 탈출하는 relative symlink
- hard link semantic 보존

hard link는 거부하거나 일반 file copy로 canonicalize한다.

UID/GID는 canonical sandbox user로 normalize한다.

Manifest 표현:

- 소규모 워크스페이스는 flat `entries` snapshot을 사용할 수 있다.
- entry 수가 `treeManifestThreshold`(reference 기본 50,000)를 넘는 워크스페이스는 git과 유사한 **directory 단위 content-addressed tree object**로 저장해야 한다. 각 tree object는 자식 entry와 자식 tree digest를 참조하고 revision은 root tree digest만 가리킨다. 이 표현은 subtree 단위 부분 diff/부분 materialize를 가능하게 하고 DO storage 항목 크기 한계를 회피한다.

Path 규칙(MUST):

- path는 UTF-8이며 canonical form은 §17.4.1의 canonical text(Unicode 15.0.0 고정 NFC)다. 정규화 후 충돌하는 두 entry는 거부한다.
- workspace filesystem semantics는 case-sensitive를 canonical로 한다.
- path 구성요소는 255 bytes, 전체 path는 4096 bytes를 상한으로 한다.
- `.`/`..`/빈 구성요소를 포함한 path는 거부한다.
- entry 수와 metadata 총량은 workspace quota(§15.7)에 포함한다.

#### 17.4.1 Digest canonicalization

raw file bytes는 `sha256(rawBytes)`로 주소화한다. 구조화된 값(manifest, tree object, request digest, checkpoint envelope 등)은 다음 structured digest를 사용한다([ADR-006]).

```text
sha256(
  canonical-cbor([
    "circulusd.hash",
    1,
    domain,          // 비어 있지 않은 canonical text
    schemaVersion,   // 1..2^53−1
    normalizedPayload
  ])
)
```

digest 문자열은 `sha256:` 뒤에 lowercase hexadecimal 64자다.

Canonical CBOR profile(RFC 8949 Core Deterministic Encoding의 부분집합):

| 항목 | 규칙 |
|---|---|
| 허용 type | `null`, `false`, `true`, integer, text string, byte string, array, map |
| 거부 | floating-point(NaN, ±Infinity 포함), tag, 그 밖의 simple value, indefinite-length item, 최상위 값 뒤의 trailing byte |
| integer | −(2^53−1)..2^53−1. 모든 integer와 length argument는 최단 인코딩. `-0` 거부 |
| map key | text string만. canonical text 정규화 뒤 고유해야 하며 중복은 거부. entry는 encoded key의 길이, 그다음 bytewise 순으로 정렬(text key만 허용하므로 RFC 8949 Section 4.2.1의 bytewise 순서와 같다) |
| text | 유효한 UTF-8이고 아래 canonical text 규칙을 따른다. encode는 정규화하고, decode는 이미 canonical이 아닌 text를 거부한다 |
| 한도 | 기본 depth 64, encoded 16 MiB, item 1,000,000. 각 schema는 더 작은 한도를 둘 수 있다. digest framing은 payload에 허용된 depth를 줄이지 않는다 |
| schema | unknown field 거부. schema가 집합으로 정의한 값은 UTF-8 bytes 순으로 정렬하고, sequence는 순서를 보존한다 |

Canonical text:

- canonical text는 Unicode 15.0.0으로 고정한 NFC다. runtime이 가진 Unicode 버전과 무관하게 같은 bytes를 만들어야 한다.
- Unicode 15.0.0에서 미할당인 code point는 정규화 경계다. 구현은 그 code point 사이의 text만 정규화한다. Unicode 15.0.0보다 오래된 runtime은 canonical text를 만들 수 없으므로 거부한다.
- 연속 non-starter가 30개를 넘는 text는 canonical form이 없으므로 encode와 decode 모두 거부한다. golang.org/x/text NFC는 이런 run에 U+034F를 삽입하지만(UAX #15 Stream-Safe Text Format) Unicode NFC와 TypeScript 구현은 그렇게 하지 않으므로, 구현은 text를 고쳐 쓰지 않고 거부한다. 이미 NFC인 text(예: U+00E1 뒤 U+0301 30개)도 거부한다.
- run은 x/text의 규칙으로 센다. non-starter는 canonical combining class가 0이 아니거나 앞 code point와 결합하는 code point(예: Hangul Jamo V·T, U+0BBE)다. code point마다 compatibility decomposition의 첫 starter 앞 non-starter 수를 run에 더하고, 그 수가 0인 code point는 decomposition의 마지막 starter 뒤 non-starter 수로 새 run을 시작한다. Hangul LV 음절은 1, LVT 음절은 2로 run을 시작한다. 이 수는 x/text의 Unicode 15.0.0 table에서 생성한다. canonically equivalent한 text는 같은 run을 가지므로 입력과 그 NFC는 같은 판정을 받는다.
- Go 구현은 x/text NFC 결과가 입력과 canonically equivalent하지 않으면 그 text를 거부한다.
- canonical encoder 밖의 canonical text 검사(identifier, audit text, manifest 등)도 runtime 정규화기가 아니라 이 고정 규칙(Go `canonical.IsCanonicalText`, TypeScript `isCanonicalText`)을 사용한다. 검사는 거부만 하고 text를 고쳐 쓰지 않는다.
- Go와 TypeScript 구현은 공유 golden vector(`packages/protocol-types/fixtures/canonical-text-nfc-v1.json`)로 같은 bytes와 같은 거부를 만드는지 검증한다. 이 vector는 compatibility fixture로서 규범이다.

JSON에서 온 값 중 safe integer가 아닌 number는 canonical CBOR에 직접 들어갈 수 없으며 versioned wrapper를 통해서만 들어간다([ADR-015]).

Workspace tree entry는 inode, uid, gid, timestamp를 digest에 포함하지 않는다. mode는 file `0644` 또는 `0755`, directory `0755`, symlink `0777`로 정규화한다. flat 표현과 directory object 표현은 같은 logical root digest를 계산해야 한다.

### 17.5 `materialized-manifest` projection

기본 projection mode다.

```text
Workspace DO
     │ snapshot + required blobs
     ▼
sandbox local /workspace
     │ command/process mutations
     ▼
post-exec filesystem scan
     │
     ▼
canonical mutation set
     │
     ▼
Workspace DO commit
```

Correctness는 inotify/fanotify event에만 의존해서는 안 된다. 초기 구현은 실행 전/후 canonical manifest 비교를 authoritative diff로 사용한다.

watcher는 성능 최적화 hint로 MAY 사용한다.

가속 diff 경로:

```yaml
workspace:
  diffStrategy: auto   # auto | full-scan | overlayfs
```

- `full-scan`은 언제나 correctness reference다.
- full scan은 scan 중 다른 object로 바뀐 파일(예: FIFO)을 열 때 block되지 않고 동시 변경으로 거부한다. root 아래 128단계보다 깊은 directory는 quota 초과로 거부한다.
- materialization이 read-only lower(고정 snapshot tree) + invocation/sandbox 전용 overlayfs upper로 구성되는 경우(NsJail/Docker의 host-prepared tree, §17.8), `overlayfs` 모드는 **upperdir 내용과 whiteout을 canonical mutation set으로 사용할 수 있다**. rename은 delete+create로 canonicalize된다(full-scan diff와 동일한 semantics).
- `auto`는 위 조건을 충족하면 overlayfs, 아니면 full-scan을 선택한다.
- overlayfs 모드에서도 주기적/표본 full-scan 대조 검증을 SHOULD 수행하고 불일치는 sandbox violation event로 기록한다.
- mtime/size 기반 manifest cache는 어느 모드에서든 hint일 뿐 authority가 아니다.

### 17.6 Large file handling

대형 file은 Workspace DO request body에 전체 bytes를 반복 전달하지 않는다.

```text
sandboxd
  └── hash + upload blob
          │
          ▼
Workspace Blob Store
          │ digest
          ▼
Workspace DO commit metadata
```

upload capability는 해당 workspace/invocation에만 유효해야 하며 arbitrary object key를 지정할 수 없어야 한다.

Quota 정산:

- upload capability 발급 시 예상 크기를 workspace quota에서 reservation하고, commit 시 실제 크기로 정산한다.
- commit되지 않은 upload는 reservation 만료 시 해제하고 object는 GC의 two-epoch 삭제(§16.4.3)로 수거한다(§49.10).

### 17.7 Experimental FUSE mode

**예약.** FUSE projection(`fuse-experimental`)은 설정 schema(§45)가 받지 않는 값이다. `workspace.projectionMode`와 `execution.workspaceProjection`은 `materialized-manifest`만 받으며 parser는 다른 값을 거부한다. wire enum과 `SandboxSpec`의 projection 값에는 `fuse-experimental`이 남아 있지만 reference NsJail provider는 `materialized-manifest`가 아닌 projection의 sandbox 생성을 거부한다. FUSE projection의 mount, diff, commit 규칙이 정의되기 전까지 예약으로 둔다.

설정에 쓸 수 있는 값:

```yaml
workspace:
  projectionMode: materialized-manifest
```

### 17.8 Backend별 materialization 전송

Materialization의 correctness 계약은 backend와 무관하지만 전송 메커니즘은 backend별로 다르고 성능을 좌우하므로 reference 구현을 명시한다.

공통(MUST):

- compute node는 digest 검증된 node-local blob cache를 유지한다. cache 공유 범위는 §16.2의 dedup 정책을 따른다.
- sandbox에 노출되는 tree는 sandbox 전용으로 준비한다. 공유 blob cache directory를 sandbox 안에 직접 mount하지 않는다.
- blob cache에서 hardlink/reflink로 sandbox tree를 구성할 수 있으나, 이 경우 lower는 read-only로 mount하고 모든 쓰기를 upper/scratch로 격리하여 cache 오염을 방지한다.

| Backend | Reference 전송 |
|---|---|
| NsJail | host가 준비한 snapshot tree를 read-only bind + overlay upper(또는 rw materialized dir) |
| Docker | 동일한 host-prepared tree를 bind/volume mount |
| Firecracker | host가 snapshot tree로부터 빌드한 ext4(또는 read-only erofs + writable upper) 이미지를 virtio-blk로 attach; 소규모 워크스페이스/증분 갱신은 vsock streaming을 MAY 사용 |

- Firecracker 경로의 이미지 빌드 비용은 blob cache와 이전 revision 이미지의 delta 재사용으로 완화한다.
- 전송 방식과 무관하게 commit semantics(§18.2)와 mutation set 산출 규칙(§17.5)은 동일해야 한다.

## 18. Workspace 동시성

하나의 workspace에 여러 session이 연결될 수 있지만 mutable native execution은 기본적으로 workspace당 하나의 write lease만 가진다.

```text
Session A ─┐
Session B ─┼── Workspace W
Session C ─┘
```

### 18.1 Workspace write lease

mutable lease는 하나의 invocation에 결속되고, 갱신 가능하며, 최대 보유 시간을 가진다([ADR-005]).

```ts
interface WorkspaceWriteLease {
  leaseId: string;
  workspaceId: string;
  tenantId: string;
  userId: string;
  invocationId: string;
  requestDigest: string;
  effectId: string;
  sessionId: string;
  sandboxId: string;
  backend: "nsjail" | "docker" | "firecracker" | "unkernel" | "gvisor" | "kata";
  baseRevision: number;

  leaseGeneration: number;
  dispatchAttempt: number;
  turnLeaseGeneration: number;
  placementGeneration: number;
  sandboxGeneration: number;
  projectionGeneration: number;
  authorizationGeneration: number;

  issuedAt: number;
  expiresAt: number;
  maximumHoldDeadline: number;
  renewalSequence: number;
  enqueueSequence: number;      // Workspace DO가 할당하는 단조 증가 FIFO 순번
}
```

규칙:

- file read는 병렬 허용
- direct file RPC write는 revision 기반 optimistic concurrency
- native command가 workspace를 변경하는 동안 sandbox가 write lease 소유
- lease 동안 외부 direct write는 대기 또는 conflict
- stale generation의 commit은 거부
- write conflict 자동 overwrite 금지

획득(MUST):

- lease 획득에는 현재 TurnAuthority와 그 effect의 현재 dispatch permit이 필요하다(§35.1.1). workspace와 tenant identity는 authority에서 얻고 요청 본문에서 받지 않는다.
- 같은 invocation ID와 request digest의 획득 요청은 멱등이다. 다른 request digest는 거부한다.
- 대기열은 Workspace DO가 할당한 `enqueueSequence`의 strict FIFO다([ADR-009]). timestamp나 caller priority는 순서를 정하지 않는다. queue token을 가진 재시도는 원래 위치를 유지하며 새 순번을 할당하지 않는다. 취소되었거나 timeout된 head는 transaction 안에서 건너뛴다.
- 대기 중인 동일 요청이 같은 turn lease generation에서 더 긴 `turnLeaseExpiresAt`을 제시하면, 현재 유효한 admission을 검증하고 같은 트랜잭션에서 대기자의 authority를 교체한다. 기존 `enqueueSequence`와 `acquireDeadline`을 유지한다. 같거나 더 짧은 기한을 제시한 재시도는 저장된 기한을 줄이지 않는다.
- 대기열 선두에 쓰기 임대를 발급할 때 요청의 `turnLeaseExpiresAt`이 저장된 기한보다 이르면 `FAILED_PRECONDITION`으로 거부하고 순번을 유지한다. 요청자는 현재 기한으로 다시 시도한다.
- read-only invocation은 writer queue에 들어가지 않는다(§18.6).
- 대기열은 최대 64개 waiter를 담는다(아직 head에 이르지 않은 취소·timeout waiter 포함). 대기열이 가득 차면 새 `queue` admission은 상태를 바꾸지 않고 `RESOURCE_EXHAUSTED`로 거부한다. 이미 대기 중인 invocation의 재시도와 `fail` policy의 conflict receipt는 영향을 받지 않는다.

갱신과 만료(MUST):

- 갱신은 같은 현재 generation 집합에 대해 다음 `renewalSequence`(현재 + 1)만 받는다. 같은 sequence의 재시도는 같은 expiry를 반환하며 lease를 두 번 연장하지 않는다.
- 갱신은 `maximumHoldDeadline`을 넘을 수 없다. 최대 보유 시간은 갱신에 의한 대기열 기아를 막는다.
- 만료 뒤에는 대체 owner가 없더라도 갱신과 commit이 모두 실패한다. 재획득은 새 `leaseGeneration`과 새로 materialize한 projection을 사용한다.
- lease 재획득만으로 재실행 권한이 생기지 않는다. 이미 dispatch된 effect는 여전히 replay policy와 §35.7 복구 결정을 따른다.
- 갱신이 실패하면 executord는 stdin과 child process admission을 멈추고, process group 또는 cgroup을 취소하고, sandbox를 quarantine한다. process 정리가 늦어져도 generation fencing이 durable state를 보호한다.

commit(MUST):

- Workspace revision, invocation ledger 결과, lease 소비/해제는 하나의 Workspace DO transaction으로 commit한다.
- Session settlement는 Workspace lease를 연장하지 않으며, lease 해제를 Session settlement 뒤로 미루지 않는다.

Lease 획득 대기 정책:

```yaml
workspace:
  leaseWaitPolicy: queue    # queue | fail
  leaseAcquireTimeout: 120s
```

- 대기 중 effect는 `dispatched` 상태지만 start claim(§35.1.2)을 소비하지 않았으므로 command 실행은 시작되지 않았다. client에는 ephemeral `tool.lease.waiting` 이벤트를 전달한다.
- start claim 없이 lease 획득이 timeout되면 실행 전 실패가 확정된 것이므로 effect를 `error`로 settle한다. 응답에는 현재 lease 보유 session 식별 정보를 포함할 수 있다(ACL 범위 내).

### 18.2 Native mutation flow

```text
1. Session DO: effect(prepared) commit
2. Session DO: effect(dispatched) + dispatch permit (§35.1.1)
3. Workspace DO: dispatch permit으로 write lease 획득 + base revision 고정 (FIFO 대기 가능)
4. sandbox에 snapshot/delta materialize (projection generation)
5. broker: start claim 소비 (§35.1.2)
6. command/process 실행. lease 만료 전 갱신
7. sandboxd가 post-exec manifest 생성
8. mutation set + blob upload 준비 (protect-before-reference, §16.4.2)
9. Workspace DO commit(invocationId, requestDigest, baseRevision, leaseGeneration, protection permit)
10. Workspace DO가 새 revision + invocation ledger + lease 소비/해제를 하나의 transaction으로 기록
11. workspaceCommitId 반환
12. Session DO: effect(externally_committed → settled)
13. 다음 engine step에 tool result를 settlement로 제공
```

### 18.3 Invocation Ledger

Workspace DO는 mutation commit을 invocation ID로 deduplicate한다.

```ts
interface WorkspaceInvocationRecord {
  invocationId: string;
  requestDigest: string;
  baseRevision: number;

  status: "committed" | "rejected";
  result?: {
    workspaceCommitId: string;
    revision: number;
    rootDigest: string;
  };
}
```

동일 `invocationId`로 재요청 시:

- `requestDigest` 동일 + committed → 기존 결과 반환
- `requestDigest` 다름 → corruption/security error
- 이전 요청이 commit되지 않았음 → 정상 validation 후 처리

Workspace DO hot state는 command마다 decode·검증하는 하나의 host record이므로 workspace의 수명에 따라 자라서는 안 된다. 고정 window 밖의 record는 cell별 인증된 archive로 옮긴다. archive는 anchor가 hot state에 포함된 authenticated index이며, 읽을 때 content digest를 anchor로 검증한다. 어떤 record도 삭제하지 않는다.

| Hot record | Window | 비고 |
|---|---|---|
| revision | 현재 revision을 포함해 최대 16개, ledger record와 합쳐 canonical CBOR 48,000 item·2 MiB 이하 | 크기나 개수 한도를 넘으면 가장 오래된 revision부터 해당 invocation의 ledger와 함께 archive로 옮긴다. 현재 revision은 항상 남긴다. |
| `pinnedSnapshots` | 최근 32개 revision 중 연속 구간 밖에서 읽기용 ticket이 고정한 revision당 한 항목 | hot state에 revision, root digest, commit한 invocation ID를 남긴다. revision 0의 invocation ID는 null이다. |
| commit 없이 종결된 invocation | 32개 | released, expired, canceled, timed out, admission expired, fail policy conflict receipt만 있는 invocation. active·queued invocation은 archive하지 않는다 |
| 예약된 lease ID | 64개 | active lease와 queue가 참조하지 않는 ID |
| 예약된 materialization ticket ID | 64개 | live ticket이나 보관 대기 중인 정산 근거가 참조하지 않는 ID |
| 쓰기용 materialization ticket | 임대당 유효한 ticket 32개 | archive로 옮기기 전의 정산용 ID와 쓰기용 ticket을 합쳐 최대 64개까지 새 발급을 허용한다. |

- archive된 invocation도 commit replay, ledger 조회, 복구(§18.4)에 hot record와 같이 응답한다. archive된 lease, ticket, commit ID의 재사용은 계속 거부한다.
- commit되지 않은 archive invocation은 다음 attempt에서 hot state로 돌아온다.
- active lease와 대기 중인 waiter는 hot state에 남는다. 쓰기용 ticket은 현재 lease의 base revision만 참조한다.
- 읽기용 ticket이 고정한 revision이 연속 구간을 벗어날 때 같은 트랜잭션에서 `pinnedSnapshots`에 참조를 추가한다. mutation마다 trusted 시각 기준으로 만료된 ticket을 제거하고 마지막 ticket이 사라진 참조를 해제한다. archive의 ledger와 ID 예약은 유지한다.
- read-only ticket은 현재 revision을 포함한 최근 32개 revision에만 발급하고, revision이 그 범위를 벗어나면 mutation이 그 ticket을 회수한다. `workspace.read`만 가진 principal이 오래된 revision을 고정해 hot window를 키우거나 writer를 막을 수 없게 하기 위해서다. 회수된 ticket ID는 재사용할 수 없다.
- live read-only ticket은 workspace당 최대 32개다. 그 이상은 하나가 만료될 때까지 `RESOURCE_EXHAUSTED`로 거부한다.
- 유효한 쓰기용 ticket은 같은 lease fence와 원래 발급 입력(권한 범위, invocation, revision, sandbox, backend, projection generation, 요청 TTL)이 모두 일치하는 경우에만 재생한다. 한도에 도달해도 같은 요청은 기존 ticket을 반환하며 만료 시각을 연장하지 않는다. 읽기용 한도와 쓰기용 한도는 독립적이다. 한도에 걸린 새 쓰기용 ticket 요청은 상태를 변경하지 않고 `RESOURCE_EXHAUSTED`로 거부한다.
- ticket의 TTL은 materialization을 시작할 수 있는 기간이다. 만료된 ticket은 다시 발급하거나 재생할 수 없다. 이미 시작한 작업은 같은 `leaseId`와 `leaseGeneration`이 유효하면 원래 ticket ID로 정산할 수 있다. 기존 lease fence, settlement authority, base revision 검사를 모두 적용한다.
- mutation과 `reconcile_write_queue`는 신뢰하는 시각을 기준으로 만료된 쓰기용 ticket을 정리한다. 아직 유효한 임대의 정산 근거는 ticket ID, 임대 ID, 임대 세대를 묶어 인증된 archive에 저장한다. 명령당 보관 한도를 넘는 ID는 선택 필드 `pendingWriteSettlements`에 최대 64개까지 보관한다. 임대를 해제하거나 다음 세대가 시작되면 이전 정산 근거는 ticket ID 재사용 방지에만 쓰인다.
- 기존 상태에 한도를 넘는 ticket이 있으면 유효한 ticket의 재생과 정산은 유지한다. 기존 초과분은 새 발급을 제한하고 만료된 항목부터 여러 명령에 걸쳐 정리한다.
- 연속 구간 밖 revision은 유효한 ticket이 고정 중인 snapshot에 한해 읽기 전용으로 materialize할 수 있다. 마지막 ticket이 만료되면 참조를 정리하기 전에도 새 발급을 거부한다(`FAILED_PRECONDITION`).
- commit 하나의 revision과 ledger record는 revision 크기 한도의 절반(24,000 item, 1 MiB)을 넘을 수 없다. 넘는 commit은 state를 바꾸지 않고 `RESOURCE_EXHAUSTED`로 거부한다. 따라서 window에는 현재 revision과 그 parent가 항상 들어간다.
- 한 command의 archive index 삽입은 최대 16개다. 그보다 큰 backlog(예: schema migration 직후)는 이후 command가 차례로 비운다. state schema 5는 schema 3과 4의 기존 revision 구간을 유지하고 빈 `pinnedSnapshots`로 시작한다. schema 4의 archive anchor를 보존하며 schema 3은 빈 archive로 시작한다.

### 18.4 Cross-DO crash recovery

다음 crash window는 정상 상태로 간주하고 복구 protocol을 정의한다.

```text
Workspace DO commit 성공
      │
      X SessionHost/agentd crash
      │
Session DO settlement 미기록
```

복구 시 Session DO의 active effect가 `dispatched` 또는 `blocked`이고 service가 workspace라면 Workspace DO invocation ledger를 조회한다.

- committed → `externally_committed`로 복구 후 settle
- 그 밖의 결과 → §35.7 복구 결정표를 따른다

ledger에 record가 없다는 판정(`absent`)은 원래 실행이 더 이상 commit할 수 없을 때에만 재실행 근거가 된다. 따라서 recovery actor는 `absent`를 근거로 재시도를 예약하기 전에 원래 attempt의 write lease가 만료되었거나 그 lease generation 또는 sandbox generation이 회전되었음을 확인해야 한다(MUST). 원래 sandbox가 유효한 lease로 아직 실행 중이면 `absent`는 "아직 commit하지 않았음"일 뿐이다.

### 18.5 Sandbox cache와 workspace write authority

같은 workspace에 backend별 sandbox cache가 동시에 존재할 수 있다.

```text
Workspace W
├── cached NsJail sandbox
├── cached Docker sandbox
├── cached Firecracker sandbox
└── one global mutable write lease
```

cache 존재가 write authority를 의미하지 않는다.

### 18.6 Read-only invocation

workspace write 권한이 없는 tool/extension의 native 실행은 write lease를 획득하지 않는다.

- snapshot은 특정 revision으로 고정하여 materialize한다.
- `/workspace`는 read-only로 mount하며 sandboxd가 이를 enforce한다.
- post-exec manifest scan과 workspace commit을 생략한다.
- 산출물은 artifact API 또는 tool 결과 payload로만 반환한다.
- read-only invocation은 write lease 보유자와 병렬로 실행될 수 있다.

manifest의 `permissions.workspace.write: false`가 이 경로의 선언적 근거이며, write 권한이 있는 extension도 tool 단위로 read-only 실행을 요청할 수 있다.

## 19. Native Execution Backend

사용자는 native 실행 환경으로 다음 중 하나를 선택할 수 있다.

- `nsjail`
- `docker`
- `firecracker`
- `unkernel`
- [`gvisor`](docs/gvisor.md)
- [`kata`](docs/kata.md)

UI 권장 표시:

```text
실행 환경
○ NsJail       — Lightweight / host kernel 공유
○ Docker       — Container / host kernel 공유
○ Firecracker  — MicroVM / guest kernel
○ unkernel     — WebAssembly Linux / ARM64 guest
○ gVisor       — runsc / 사용자 공간 Linux 시스템 콜 처리
○ Kata         — Kubernetes RuntimeClass / Pod별 guest kernel
```

### 19.1 Backend 특성

| 항목 | NsJail | Docker | Firecracker |
|---|---|---|---|
| 시작 비용 | 매우 낮음 | 낮음~중간 | 중간 |
| daemon 필요 | 아니오 | Docker daemon | 아니오, executord가 VM process 관리 |
| package artifact | read-only rootfs tree | OCI image | kernel + rootfs |
| host kernel 공유 | 예 | 예 | guest workload와 직접 공유하지 않음 |
| seccomp | Kafel/seccomp-bpf | OCI seccomp | host jailer + guest 정책 |
| cgroup | 직접 사용 | Docker runtime 경유 | jailer/executord |
| 네트워크 | netns/veth | container netns | TAP/netns |
| 권장 용도 | curated short/medium native tool, 저지연 | 범용 toolchain, OCI 호환 | hostile/high-risk native code |

NsJail이 항상 Docker보다 안전하거나 항상 약하다고 가정하지 않는다. 둘 다 shared-kernel class이며 실제 보안 강도는 namespace, mount, UID mapping, seccomp, cgroup, network policy에 따라 달라진다.

unkernel은 Node 프로세스에서 WebAssembly Linux 커널을 구동하며 AArch64 게스트 바이너리를 실행한다. 별도의 게스트 커널이 있고 하드웨어 `microvm` 최소 격리 정책에서는 선택할 수 없다. 프로토콜의 backend 값은 16이다. 초기 프로필은 vCPU 1개, 오프라인 실행, `proxy-only` secret 정책, `materialized-manifest` workspace projection을 지원한다. 서버는 SDK와 이미지, sandboxd, 명령 manifest를 사전 배치한다. 게스트 RAM 상한은 호스트 Node 프로세스의 RSS 상한과 별도로 적용한다.

### 19.2 선택 범위

사용자는 다음 범위에서 기본값을 지정할 수 있다.

1. server default
2. user default
3. workspace default
4. session override
5. tool-specific policy minimum

우선순위:

```text
tool/session explicit request
    >
workspace default
    >
user default
    >
server default
```

그 후 다음 교집합을 계산한다.

```text
requested backend
    ∩ server allowed backends
    ∩ Registry security policy
    ∩ extension supported backends
    ∩ resolved environment artifacts
    ∩ host available backends
```

교집합이 비어 있으면 실패한다.

### 19.3 Silent fallback 금지

기본적으로 backend를 조용히 변경하지 않는다.

```yaml
execution:
  fallback:
    mode: disabled
```

관리자가 fallback을 명시적으로 허용하면 응답과 audit에 requested/resolved backend를 모두 남겨야 한다. 보안 등급을 낮추는 fallback은 별도 policy opt-in이 필요하다.

### 19.4 Execution Environment Revision

여러 extension의 native package 요구사항을 하나의 immutable environment로 resolve한다.

```ts
interface ExecutionEnvironmentRevision {
  id: string;
  digest: string;
  architecture: "x86_64" | "aarch64";

  packages: Array<{
    id: string;
    version: string;
    digest: string;
  }>;

  sandboxdDigest: string;
  seccompProfileDigest: string;
  filesystemPolicyDigest: string;

  artifacts: {
    nsjail?: {
      rootfsDigest: string;
    };

    docker?: {
      imageDigest: string;
    };

    unkernel?: {
      kernelDigest: string;
      rootfsDigest: string;
      commandManifestDigest: string;
    };

    gvisor?: {
      runtimeDigest: string;
      rootfsDigest: string;
      commandManifestDigest: string;
    };

    kata?: {
      imageDigest: string;
    };

    firecracker?: {
      kernelDigest: string;
      rootfsDigest: string;
    };
  };
}
```

동일 logical toolchain definition에서 backend artifact를 생성한다.

```text
Canonical environment definition
          │
          ├── rootfs tree ───────→ NsJailProvider
          ├── OCI image ─────────→ DockerProvider
          └── ext4 rootfs+kernel → FirecrackerProvider
```

### 19.5 Sandbox cache key

sandbox reuse 여부는 최소 다음 key에서 결정한다.

```text
tenantId
+ scope identity(workspace/session/invocation)
+ backend
+ executionEnvironmentDigest
+ resourceProfileDigest
+ networkPolicyDigest
+ secretExposureClass
+ sandboxProtocolVersion
```

backend를 workspace의 단일 mutable 속성으로 취급하지 않는다. Workspace default는 **향후 요청의 선택 기본값**일 뿐이다.

## 20. 공통 ExecutionProvider API

ExecutionProvider는 일회성 command뿐 아니라 stdio MCP와 향후 browser service처럼 장기 process를 다룰 수 있어야 한다.

```ts
interface ExecutionProvider {
  capabilities(): Promise<ExecutionCapabilities>;

  ensureSandbox(
    spec: SandboxSpec,
  ): Promise<SandboxHandle>;

  materialize(
    handle: SandboxHandle,
    snapshot: WorkspaceSnapshotRef,
  ): Promise<MaterializeResult>;

  spawn(
    handle: SandboxHandle,
    request: SpawnRequest,
  ): Promise<ProcessHandle>;

  attach(
    process: ProcessHandle,
  ): AsyncIterable<ProcessEvent>;

  writeStdin(
    process: ProcessHandle,
    data: Uint8Array,
  ): Promise<void>;

  closeStdin(
    process: ProcessHandle,
  ): Promise<void>;

  signal(
    process: ProcessHandle,
    signal: ProcessSignal,
  ): Promise<void>;

  wait(
    process: ProcessHandle,
  ): Promise<ProcessResult>;

  commitWorkspace(
    handle: SandboxHandle,
    request: WorkspaceCommitRequest,
  ): Promise<WorkspaceCommitResult>;

  stop(
    handle: SandboxHandle,
  ): Promise<void>;

  destroy(
    handle: SandboxHandle,
  ): Promise<void>;

  health(
    handle: SandboxHandle,
  ): Promise<SandboxHealth>;
}
```

편의 API로 `exec()`를 MAY 제공한다.

```text
exec = spawn → optional writeStdin → closeStdin → wait
```

### 20.1 SandboxSpec

```ts
interface SandboxSpec {
  launchAuthority: OpaqueSandboxAuthority;

  backend: "nsjail" | "docker" | "firecracker" | "unkernel" | "gvisor" | "kata";
  executionEnvironmentDigest: string;

  resourceProfile: string;
  networkPolicy: NetworkPolicy;
  workspaceProjection: "materialized-manifest" | "fuse-experimental";

  scope: "workspace" | "session" | "invocation";

  idleTimeoutSeconds: number;
  maximumLifetimeSeconds: number;
}
```

extension이 `tenantId`, `workspaceId`, `sandboxId`, host path를 직접 지정하게 해서는 안 된다.

### 20.2 SpawnRequest

```ts
interface SpawnRequest {
  invocationId: string;

  executable: string;
  arguments: string[];
  workingDirectory: string;

  environmentHandles: SecretHandle[];

  timeoutSeconds: number;
  outputLimitBytes: number;

  stdinMode: "closed" | "stream";
}
```

`executable`은 manifest/environment allowlist에서 resolve해야 하며 arbitrary host path로 해석해서는 안 된다.

현재 `executord -> sandboxd` private RPC의 `Spawn` 경계는 Session
`DispatchPermit`과 `WorkspaceProtectionPermit`을 함께 요구한다. `sandboxd`는 runner 호출
전에 다음 구조적 관계를 fail-closed 검증한다.

- dispatch service가 `EXECUTOR`, operation이 `executor.run`이고 replay policy가 알려진 값인지
- 두 permit 사이 tenant/user/session/effect가 일치하고, 두 permit과 request 사이
  invocation/request digest가 일치하는지
- sandbox ID/backend와 dispatch attempt, turn lease, placement, sandbox,
  authorization generation이 서로 일치하고 현재 sandbox generation인지
- server launch 시 고정한 backend와 canonical execution-environment SHA-256 digest가
  request의 `SandboxHandle`과 정확히 같은지
- dispatch deadline이 미래이고, read-write Workspace permit에 non-empty lease ID,
  positive lease generation과 enqueue sequence가 있으며
  `issuedAt <= now < expiresAt <= maximumHoldDeadline`인지
- RPC idempotency key의 재사용이 같은 logical request인지; 같은 key의 다른 request는
  process 시작 전에 거부하는지

이 검사는 cross-service/cross-invocation confusion과 RPC replay 충돌을 막지만 durable
Session/Workspace authority 검증을 대신하지 않는다. `sandboxd`는 opaque permit의 signature,
issuer, signing-key generation/revocation을 cryptographically 검증하지 않는다. trusted
`executord`가 private sandbox channel로 `Spawn`을 전달하기 전에 두 permit의 암호학적
진위와 현재 authority를 검증해야 하며, `sandboxd`에 state authority key를 배포해서 이
책임을 이전해서는 안 된다.

backend와 execution-environment digest는 trusted launcher가 `sandboxd` 시작 인자로 주며
server handler가 listener 생성 전에 immutable copy로 보관한다. 허용 backend는 `nsjail`,
`docker`, `firecracker`, `unkernel`, `gvisor`이고 environment digest는 lowercase canonical
`sha256:<64-hex>`여야 한다. 이 결속은 같은 sandbox ID/generation을 다른 backend나 image로
혼동하는 것을 막지만, handshake nonce proof가 backend binary나 image bytes를 attest한다는
뜻은 아니다. signed release와 실제 backend/environment qualification은 별도 gate다.

### 20.3 ProcessHandle

```ts
interface ProcessHandle {
  sandboxId: string;
  processId: string;
  invocationId: string;
  generation: number;
}
```

ProcessHandle은 opaque하다. caller가 OS PID를 권한 identity로 사용해서는 안 된다.

### 20.4 Process event

```ts
type ProcessEvent =
  | { type: "started" }
  | { type: "stdout"; data: Uint8Array }
  | { type: "stderr"; data: Uint8Array }
  | { type: "resource"; usage: ProcessUsage }
  | { type: "exit"; result: ProcessResult }
  | { type: "error"; code: string; message: string };
```

stdout/stderr는 backpressure와 output limit을 MUST 가진다.

### 20.5 Cancellation

cancel은 단일 PID kill이 아니라 sandboxd가 관리하는 process group/cgroup 전체를 종료해야 한다. timeout도 같은 경로를 사용한다.

### 20.6 Protocol versioning

`platformd ↔ executord ↔ sandboxd` protocol에는 다음을 포함한다.

- protocol version
- feature bitmap
- sandbox generation
- invocation ID
- request digest
- maximum frame size

서로 호환되지 않는 version은 fail-closed한다.

## 21. NsJailProvider

NsJail은 OCI container engine이 아니라 Linux process isolation tool이지만, 본 플랫폼에서는 `ExecutionProvider`를 구현하는 first-class lightweight backend로 취급한다.

NsJail은 Linux namespaces, cgroup, rlimit, seccomp-bpf/Kafel, chroot/pivot-root와 read-only/custom mount를 조합할 수 있으므로 curated native tool 실행에 적합하다. 단, host kernel을 공유하므로 Firecracker와 같은 VM 경계를 제공하지 않는다.

### 21.1 구조

```text
executord
    │
    ├── environment rootfs manager
    ├── UID/GID allocator
    ├── cgroup v2 controller
    ├── network namespace / nftables manager
    └── nsjail launcher
            │
            ▼
       NsJail sandbox
       ├── sandboxd (PID 1/supervisor)
       ├── read-only environment rootfs
       ├── /workspace
       ├── /scratch
       ├── tmpfs /tmp
       └── private control UDS
```

NsJail binary나 config를 extension/user가 직접 호출하거나 수정할 수 없어야 한다. `executord`만 launcher 권한을 가진다.

### 21.2 Rootfs model

NsJail은 Docker처럼 image lifecycle을 제공하지 않으므로 플랫폼이 rootfs를 관리한다.

```text
ExecutionEnvironmentRevision
        │
        └── nsjail.rootfsDigest
                │
                ▼
/var/lib/pi-platform/environments/<digest>/nsjail/rootfs
```

rootfs 요구사항:

- root 소유의 immutable directory/tree
- digest 검증 후 등록
- sandbox에서는 read-only bind/pivot-root
- 동일 rootfs를 여러 jail이 read-only 공유 가능
- system package manager write/install은 runtime 중 기본 금지
- mutable data는 `/workspace`, `/scratch`, `/tmp`, `/run` 등 명시된 mount에만 허용

동적 package 설치가 필요한 extension은 사전에 새로운 `ExecutionEnvironmentRevision`을 빌드해야 한다.

### 21.3 Namespace policy

reference production policy는 다음 namespace를 사용한다.

```text
USER   required
MOUNT  required
PID    required
IPC    required
UTS    required
NET    required
CGROUP recommended/host-managed cgroup v2
TIME   optional
```

`executord`가 host capability 검사 결과를 바탕으로 필요한 namespace를 생성할 수 없으면 해당 backend를 unavailable로 표시한다. production에서 보안 namespace를 조용히 비활성화해서 계속 실행해서는 안 된다.

### 21.4 UID/GID policy

sandbox process가 host root 권한으로 실행되어서는 안 된다.

권장 흐름:

```text
executord(root/capability-restricted launcher)
    │
    ├── sandbox 전용 host UID/GID 할당
    ├── user namespace mapping 설정
    └── nsjail 시작
           │
           ▼
inside uid 0 또는 sandbox uid
maps to unique unprivileged host uid/gid
```

- sandbox마다 고유한 host UID/GID를 할당하는 것을 SHOULD 한다.
- rootfs는 sandbox UID가 수정할 수 없어야 한다.
- Workspace projection은 해당 sandbox UID가 필요한 경로만 쓰게 한다.
- `setuid` binary를 허용하기 위해 `no_new_privs`를 끄는 설정을 사용해서는 안 된다.
- retained Linux capabilities는 기본 0개다.

### 21.5 Mount policy

기본 mount model:

```text
/                  environment rootfs, read-only
/workspace          workspace projection, rw only with lease
/scratch            ephemeral quota-controlled rw
/tmp                 tmpfs rw, size limited
/run                 tmpfs rw, minimal
/proc                minimal proc mount
/dev/null            explicit device
/dev/zero            explicit device
/dev/urandom         explicit device
```

다음 host path를 bind mount해서는 안 된다.

- `/var/run/docker.sock`
- `/run/containerd/*`
- `/dev/kvm`
- `/proc/sys` writable
- `/sys` writable
- host `/home`
- host `/root`
- platform data directory 전체
- object-store credential directory

mount source path는 user request에서 직접 받지 않고 environment/sandbox metadata에서 `executord`가 계산한다.

### 21.6 Seccomp policy

NsJail의 Kafel/seccomp-bpf를 사용한다.

정책 원칙:

- seccomp profile은 `ExecutionEnvironmentRevision`에 digest로 고정
- user/extension이 raw seccomp string을 제공하지 못함
- baseline은 privilege escalation, host introspection, kernel attack surface를 줄이는 방향으로 구성
- toolchain별 필요한 syscall 차이를 conformance test로 관리
- thread/process 생성이 필요한 runtime은 필요한 범위만 허용
- nested namespace creation, ptrace, arbitrary mount, kernel module, raw privileged operation 등은 기본 차단
- seccomp 위반은 structured sandbox violation event로 기록

가능한 environment에서는 allowlist 기반 profile을 권장하되, LibreOffice/Chromium처럼 syscall surface가 넓은 environment는 검증된 baseline deny policy를 사용할 수 있다.

### 21.7 Resource control

resource limit의 authority는 `executord`가 생성한 cgroup v2 subtree다. NsJail rlimit은 추가 방어선으로 사용한다.

적용 항목:

- CPU quota/weight
- memory.max
- memory.swap.max
- pids.max
- wall clock timeout
- RLIMIT_NOFILE
- RLIMIT_FSIZE
- optional RLIMIT_AS/CPU
- scratch disk quota

OOM/timeout/cancel 시 sandboxd process group과 cgroup 전체를 종료한다.

### 21.8 Network policy

기본값은 isolated NET namespace와 loopback만 허용하는 `none`이다.

```text
Host
├── executord
└── nsjail netns
    └── lo only
```

network를 허용할 경우 reference production 구현은 `executord`가 veth pair를 만들고 jail에 한쪽 interface를 전달하며 host nftables/proxy에서 egress를 제한한다.

```text
NsJail netns
    │ veth
    ▼
host policy namespace/bridge
    │ nftables + DNS/egress proxy
    ▼
allowed LAN destinations
```

NsJail의 userland networking(`pasta`)은 development/rootless 실험 모드로 MAY 지원한다. production allowlist를 `pasta` 자체에만 의존해서는 안 되며, 플랫폼 egress policy와 통합되지 않는 경우 비활성화한다.

### 21.9 sandboxd control channel

NsJail sandbox에는 private host directory 하나만 control socket용으로 bind mount한다.

```text
/run/pi-platform/sandboxes/<sandboxId>/
└── control.sock
```

규칙:

- directory는 `executord`만 생성
- random sandbox ID + generation 사용
- mode/ownership 제한
- sandboxd가 one-time handshake 완료 후 capability nonce 폐기
- 다른 sandbox socket directory를 mount하지 않음
- public TCP listener 사용 금지

### 21.10 Lifecycle

workspace/session scope에서는 하나의 NsJail instance 안에서 sandboxd를 장기 실행하여 여러 process를 spawn할 수 있다.

```text
ensureSandbox
  ↓
nsjail + sandboxd start
  ↓
materialize
  ↓
spawn / wait 반복
  ↓
idle timeout / lifetime
  ↓
destroy namespace + cgroup + scratch
```

`invocation` scope는 command마다 새 jail을 만들 수 있다.

### 21.11 제한사항

- host kernel 공유: kernel escape는 host compromise로 이어질 수 있음
- OCI image runtime이 아님: rootfs extraction/build/update를 플랫폼이 담당
- CRIU/process migration을 지원하지 않음
- Docker image에 의존하는 third-party tool을 그대로 실행하려면 별도 environment 변환이 필요
- privileged container semantics, nested Docker, host device passthrough는 지원하지 않음
- Firecracker가 요구되는 trust class를 NsJail로 낮출 수 없음

### 21.12 적합한 사용 사례

권장:

- Python/Node script
- compiler
- ffmpeg
- pandoc
- 일반 CLI
- stdio MCP
- 내부에서 검증한 document tool
- 짧고 빈번한 native command

조건부:

- LibreOffice
- Chromium/headless browser
- 복잡한 language runtime

이들은 더 넓은 seccomp/mount 정책과 shared-memory/device 요구가 있어 별도 curated environment와 conformance test가 필요하다.

비권장:

- 명시적으로 hostile한 arbitrary binary
- kernel exploit 연구 workload
- 강한 tenant boundary가 필수인 외부 사용자 코드

이 경우 Firecracker를 사용한다.

### 21.13 Provider availability test

`platformctl doctor`는 NsJail backend에 대해 최소 다음을 실제 실행해 검증한다.

```text
✓ USER/MOUNT/PID/IPC/UTS/NET namespace
✓ cgroup v2 resource limit
✓ no_new_privs 유지
✓ capability drop
✓ read-only rootfs
✓ workspace-only write
✓ seccomp denial
✓ host path invisibility
✓ network default deny
✓ timeout 시 process tree kill
✓ sandboxd UDS authentication
✓ sandbox destroy 후 namespace/cgroup/scratch cleanup
```

## 22. DockerProvider

### 22.1 구조

```text
executord
    │ Docker API
    ▼
Docker daemon
    │
    ▼
sandbox container
├── sandboxd
├── toolchain from ExecutionEnvironmentRevision
├── /workspace
├── read-only rootfs
└── writable scratch/tmpfs
```

Docker daemon socket은 `executord`만 접근할 수 있다.

```text
User code        X Docker socket
Pi Worker        X Docker socket
Extension        X Docker socket
platformd        X Docker socket
sandboxd         X Docker socket
executord        ✓ Docker socket
```

### 22.2 Image resolution

Docker image는 Extension manifest가 직접 지정하지 않는다.

```text
ExecutionEnvironmentRevision
        │
        └── artifacts.docker.imageDigest
                │
                ▼
DockerProvider
```

실행 시 tag가 아니라 immutable digest를 사용한다.

### 22.3 기본 보안 설정

모든 sandbox container에 다음을 적용한다.

```text
non-root user
read-only root filesystem
tmpfs /tmp and /run
cap-drop ALL
no-new-privileges
pinned seccomp profile
PID limit
CPU limit
memory + swap limit
scratch disk quota
timeout
network disabled by default
Docker socket unmounted
host namespace sharing disabled
privileged=false
host devices none by default
```

Docker의 default seccomp만으로 extension-specific policy가 완성되었다고 가정하지 않는다. environment conformance에서 필요한 syscall을 검증하고 platform seccomp profile digest를 고정한다.

### 22.4 `sandboxd`

container entrypoint는 reference implementation에서 `sandboxd`다.

```text
container PID 1: sandboxd
      │
      ├── spawn process
      ├── process group/cgroup tracking
      ├── workspace manifest
      └── private UDS
```

control channel은 host의 sandbox별 private Unix domain socket directory를 mount하여 사용한다. public TCP listener를 기본으로 사용하지 않는다.

### 22.5 Rootless Docker

Rootless Docker는 선택 기능으로 제공한다. cgroup v2와 systemd delegation 조건을 doctor에서 확인한다.

```yaml
executors:
  docker:
    mode: rootless
    socket: unix:///run/user/1001/docker.sock
```

Reference full profile에서는 system Docker를 허용하되, 사용자 코드가 daemon socket에 도달할 경로를 만들지 않는다.

### 22.6 보안 분류

Docker는 Firecracker와 달리 host kernel을 공유한다. hostile workload가 kernel escape risk를 수용할 수 없는 경우 정책은 Firecracker를 요구해야 한다.

## 23. FirecrackerProvider

### 23.1 구조

```text
executord
    │
    ├── firecracker API socket
    ├── jailer
    ├── cgroup v2
    ├── network namespace
    └── TAP / nftables
          │
          ▼
Firecracker microVM
├── pinned Linux kernel
├── read-only base rootfs
├── writable scratch disk
├── sandboxd
├── vsock control channel
└── optional network interface
```

Firecracker는 Linux x86_64/aarch64 호스트와 KVM을 요구한다. production 격리에서는 jailer, cgroup, namespace, privilege dropping을 함께 사용한다.

### 23.2 필수 정책

- Firecracker와 jailer version/digest 동일 release set
- 검증된 pinned binary 사용
- microVM마다 고유 UID/GID
- microVM별 cgroup
- API socket은 executord 전용 private path
- jail root path를 user input으로 받지 않음
- read-only kernel/base rootfs
- writable scratch disk 분리
- control traffic은 vsock
- TAP는 network policy가 필요할 때만 생성
- host nftables/proxy로 egress 제한
- guest shutdown 실패 시 Firecracker process 강제 종료
- VM 종료 후 scratch 폐기 또는 명시적 workspace/artifact commit만 보존

### 23.3 Environment artifact

```text
ExecutionEnvironmentRevision
        │
        ├── kernelDigest
        └── rootfsDigest
                │
                ▼
FirecrackerProvider
```

Docker/NsJail과 동일한 canonical package manifest에서 guest rootfs를 생성한다.

### 23.4 `sandboxd`

Firecracker guest의 init 과정에서 `sandboxd`를 실행한다.

```text
host executord
    │ vsock
    ▼
guest sandboxd
```

handshake에는 sandbox ID, generation, protocol version, one-time nonce를 사용한다. guest가 tenant/workspace identity를 임의로 선택할 수 없어야 한다.

### 23.5 Network

기본 `none`에서는 guest NIC 자체를 만들지 않는 것을 권장한다. control channel은 vsock만 사용한다.

네트워크가 필요할 때:

```text
guest eth0
   │ TAP
   ▼
host sandbox netns
   │ nftables/DNS proxy/egress proxy
   ▼
allowed destinations
```

### 23.6 Conformance

동일 `ExecutionEnvironmentRevision`이 NsJail, Docker, Firecracker artifact를 모두 제공하는 경우 같은 tool contract에 대해 결과 semantics를 검증한다.

비트 단위 결과가 필수는 아니지만 다음은 동일해야 한다.

- command availability
- declared file output
- exit/result classification
- workspace commit semantics
- timeout/cancel semantics
- network policy semantics
- secret exposure semantics

## 24. Backend 전환

Workspace는 backend별 cache를 가질 수 있으므로 "backend 전환"은 filesystem을 한 runtime에서 다른 runtime으로 이전하는 작업이 아니다. authoritative Workspace DO는 backend와 독립적이다.

### 24.1 Default backend 변경

Workspace default backend 변경은 다음 turn/invocation부터 사용할 기본 선택을 바꾼다.

```text
Workspace DO authoritative revision
            │
   ┌────────┼─────────┐
   ▼        ▼         ▼
 NsJail   Docker   Firecracker
 cache    cache      cache
```

변경 조건:

- active mutable execution이 없어야 함
- 현재 write lease가 없어야 함
- 현재 sandbox의 pending commit이 없어야 함

변경 절차:

```text
1. new mutable command admission 잠시 중단
2. active write lease 없음 확인
3. pending workspace commit settle 확인
4. workspace default backend CAS update
5. 필요한 경우 새 backend sandbox lazy-create
6. latest workspace revision materialize
7. health check
8. admission 재개
```

기존 backend cache는 즉시 destroy할 필요가 없으며 cache policy에 따라 idle eviction할 수 있다.

### 24.2 Session override

Session override는 workspace default와 독립적이다.

```text
Session A → nsjail
Session B → docker
Session C → firecracker
        │
        └── same Workspace W
```

단, mutable write lease는 workspace 전체에서 하나다.

### 24.3 지원하지 않는 기능

- 실행 중 process migration
- process memory snapshot 변환
- open socket 이동
- host PID/container PID/guest PID 간 이전
- sandbox local uncommitted change의 backend 간 자동 이전

## 25. Sandbox Scope

reference 설정의 `sandboxScope`는 고정 `workspace`가 아니라 `auto`다. 설정 parser는 기본값을 채우지 않으므로 값을 명시한다(§45).

```yaml
execution:
  sandboxScope: auto
```

지원 값:

- `auto`
- `session`
- `invocation`
- `workspace` — **예약.** 설정 schema(§45)는 이 값을 받지 않는다. 재사용 sandbox에 남은 process와 미커밋 upperdir가 다음 invocation의 mutation set에 섞이지 않게 하는 규칙이 정의되기 전까지 예약으로 둔다.

### 25.1 `auto` 결정

reference policy:

```text
workspace single-owner + curated tools + raw secret 없음
    → workspace (예약; 그 전까지는 session)

shared workspace / user별 process state 분리 필요
    → session

unreviewed native binary / high-risk one-shot
    → invocation
```

관리자/Registry는 최소 scope를 요구할 수 있고 사용자는 더 강한 scope를 요청할 수 있다.

### 25.2 Scope 비교

| Scope | 시작 비용 | cache 효율 | process-state 격리 |
|---|---:|---:|---:|
| workspace | 낮음 | 매우 높음 | 낮음 |
| session | 중간 | 높음 | 높음 |
| invocation | 높음 | 낮음 | 매우 높음 |

### 25.3 Sandbox cache key

Scope identity만으로 sandbox를 찾으면 안 된다. 다음 전체 key가 같아야 reuse할 수 있다.

```text
scope identity
backend
ExecutionEnvironmentRevision digest
resourceProfile digest
networkPolicy digest
secretExposureClass
sandboxd protocol version
```

network policy, environment 또는 secret exposure class가 바뀌면 기존 sandbox를 그대로 재사용해서는 안 된다.

policy가 cache key에 들어갈 때는 generation 숫자가 아니라 canonical effective-policy digest(불변 policy snapshot과 emergency overlay의 교집합, §29.4)를 쓴다([ADR-008]).

## 26. Sandbox Lifecycle

```text
absent
  │ ensureSandbox
  ▼
starting
  │ sandboxd handshake + health
  ▼
ready
  │ spawn
  ▼
busy / service-running
  │ process exit
  ▼
ready
  │ idle timeout / max lifetime / pressure
  ▼
draining
  │ no active process + pending commit settled
  ▼
stopping
  │
  ▼
absent
```

### 26.1 기본 정책

- sandbox는 lazy start
- authoritative filesystem은 Workspace DO
- sandbox cache는 폐기 가능
- maximum lifetime 이후 교체
- environment digest 변경 시 새 sandbox
- network/resource/secret exposure key 변경 시 새 sandbox
- policy/placement generation stale 시 새 invocation admission 금지
- active process가 있는 sandbox는 일반 idle eviction 대상이 아님

### 26.2 Destroy invariant

`destroy()` 완료 후 backend별 resource가 남아서는 안 된다.

NsJail:

- namespace/process
- cgroup
- control UDS
- scratch directory/quota
- network veth/nftables

Docker:

- container
- network namespace/rules
- control UDS
- scratch volume

Firecracker:

- VM process
- jail directory
- API socket
- TAP/netns/nftables
- scratch disk
- vsock allocation

cleanup가 일부 실패하면 orphan record를 남기고 reconciler가 재시도한다.

### 26.3 Reconciler

`executord` restart 이후 host에 남은 sandbox resource와 durable lease/cache record를 reconcile한다.

unknown resource를 사용자 traffic에 재사용하지 않는다. ownership을 검증할 수 없으면 destroy/quarantine한다.

## 27. MCP Gateway

MCP 연결은 Pi Worker가 raw process/network handle로 직접 관리하지 않는다.

```text
Pi Worker
    │ scoped MCP binding + TurnAuthority
    ▼
MCP Gateway
├── Local stdio MCP
└── LAN Streamable HTTP MCP
```

### 27.1 stdio MCP

stdio MCP는 장기 양방향 process가 필요하므로 `ExecutionProvider.spawn/attach/writeStdin/wait`를 사용한다.

```text
Pi Worker
    │
    ▼
MCP Gateway
    │
    ▼
ExecutionProvider
    │
    ├── NsJail
    ├── Docker
    └── Firecracker
          │
          ▼
      mcp-server process
      stdin ⇄ stdout
```

MCP Gateway가 process handle과 JSON-RPC request ID mapping을 보유한다. Pi extension에는 OS PID나 raw stdin FD를 노출하지 않는다.

stdio MCP lifecycle:

```text
ensure sandbox
→ spawn MCP server
→ initialize handshake
→ tools/list + filtering
→ repeated JSON-RPC calls
→ cancellation/health
→ server restart if policy allows
→ shutdown / sandbox eviction
```

MCP server restart 시 in-flight request를 자동 replay하려면 해당 tool의 replay policy가 이를 허용해야 한다.

### 27.2 Streamable HTTP MCP

오프라인 환경에서는 허용된 내부 endpoint만 사용한다.

```yaml
mcpServers:
  internal-git:
    transport: streamable-http
    endpointRef: lan-service/internal-git
```

raw arbitrary URL 입력 대신 admin registry의 endpoint reference를 사용하는 것을 권장한다.

### 27.3 Tool filtering

MCP server가 제공하는 모든 tool을 Pi에 그대로 노출하지 않는다.

```text
MCP tools
├── repository.read       allow
├── repository.create     allow
├── repository.delete     deny
└── organization.admin    deny
```

filter는 `tools/list` 시점뿐 아니라 실제 `tools/call` 직전에도 다시 적용한다.

### 27.4 Credential

Credential은 MCP Gateway가 보유하며 extension에는 handle만 전달한다. token passthrough를 기본 금지하고 audience/endpoint binding을 검증한다.

### 27.5 Backend affinity

stdio MCP server가 workspace/session scope로 장기 실행되는 경우 해당 MCP process는 생성 당시 backend/environment/scope cache key에 묶인다. Session backend override가 바뀌면 기존 MCP process를 다른 backend의 process로 간주해서 재사용해서는 안 된다.

### 27.6 Protocol 협상과 server-initiated request

- server별 설정에 MCP protocol version을 pin하고 initialize 협상 결과(capabilities)를 durable하게 기록한다. pin과 호환되지 않는 version 협상은 fail-closed한다.
- **server → client 방향 요청은 기본 거부한다.** sampling(`sampling/createMessage`), elicitation, `roots/list` 등은 정책으로 명시 허용한 경우에만 처리한다.
  - sampling을 허용하는 경우 Model Gateway를 경유시키고 session의 model policy/quota를 적용하며 별도 model effect로 기록한다.
  - roots는 workspace projection 경로로 제한한다.
- `tools/list_changed` 등 notification 수신 시 tool 목록을 다시 조회하고 filter를 재적용한다. 새 tool은 정책 재평가 없이 자동 노출되지 않는다.
- resources/prompts capability는 기본 미노출한다. read-only resource는 admin allowlist로 MAY 노출한다.
- Gateway는 미지원/거부 method에 JSON-RPC 표준 오류로 응답하고 audit에 기록한다.

### 27.7 Session claimed dispatch

development/reference MCP adapter는 bounded canonical call command를 provider I/O
없이 subordinate ledger에 먼저 prepare한다. fresh sealed Session start claim을
소비한 뒤에만 tool authorization, availability, credential authorization,
protocol negotiation, 단 한 번의 provider start 순서로 진행한다. 기존 MCP
repository의 독립 dispatch/start claim이나 effect commit을 이 경로의 두 번째
program counter로 사용하지 않는다. provider에는 raw Session bearer 대신 package가
seal한 non-secret exact dispatch binding만 전달한다. acceptance와 committed,
failed 또는 unknown terminal observation은 bounded cleanup deadline 안에 기록하고,
terminal payload는 provider external commit ID와 output을 함께 보존한다.
구성된 input/output과 canonical envelope을 모두 수용하지 못하는 subordinate
ledger limit은 adapter 생성 시 거부한다.

### 27.8 Native state 보존

celld에 저장하는 shared native MCP aggregate는 traffic에 비례해 자라서는 안 된다. 각 transaction은 먼저 어떤 현재 authority도 닿을 수 없는 record를 정리한다.

- invocation은 그 invocation을 가리키는 모든 grant가 settled retention(기본 1시간, 최대 7일) 이상 전에 만료됐고 결과가 settle된 경우에만 정리한다. admission된 effect는 terminal이고 turn slot을 반납했어야 하며, Session claimed wire row는 start claim이 없거나 `committed`여야 한다. 정리할 때는 그 invocation의 effect, claim, provider start, cancellation claim, server request와 그 permit, grant, tool permit, wire row를 함께 제거한다. retention 동안 settled invocation은 Load, Recover, Admit replay로 읽을 수 있다.
- `uncertain` 또는 `unknown` 실패, in-flight, 중단된 채 남은 비terminal 상태, server request reconciliation, parent cancellation, 진행 중인 server request가 남은 invocation은 settle되지 않은 것이다. gateway에는 이런 invocation을 나중에 settle할 경로가 없으므로 무기한 보존하지 않는다. 그 invocation을 가리키는 모든 grant가 unsettled retention(기본 24시간, 최대 30일) 이상 전에 만료됐고 provider start, cancellation, server request lease가 하나도 남아 있지 않으면 turn slot을 포함한 모든 record를 함께 정리한다. 그 전까지는 grant를 포함한 모든 record를 유지한다.
- effect나 wire row가 있던 invocation을 정리하면 payload가 없는 retired record(정리 시각, unsettled 여부)를 남긴다. retired record가 있는 동안 같은 invocation에 대한 grant provisioning은 `ErrInvocationRetired`로 거부하므로, 정리된 invocation을 replay해도 다시 dispatch되지 않는다. retired record는 정리 뒤 grant 최대 수명(24시간)과 settled retention을 합한 시간이 지나면 제거하고, `maximumRecords / 2`개를 넘으면 오래된 것부터 제거한다. 한 번도 쓰이지 않은 grant만 있던 invocation은 retired record를 남기지 않는다. 이 기간이 지난 뒤의 replay는 호출자의 settlement 기록으로 막아야 한다.
- turn fence는 남은 record가 가리키지 않고, 마지막 기록 뒤 grant 최대 수명(24시간)과 settled retention을 합한 시간이 지난 경우에만 제거한다. 따라서 fence보다 앞선 stale provisioning replay는 계속 그 fence에 거부된다.
- 전달된 audit row는 acknowledge된 것만 `min(256, maximumRecords / 2)`개까지 ring으로 유지한다. acknowledge되지 않은 row는 버리지 않는다.
- 한 exchange에서 ping이 아닌 server request는 최대 16개까지 audit된 거부를 만든다. 그다음 요청은 limit 초과로 audit하고 응답 없이 exchange를 포기하므로 그 call은 완료로 보고되지 않는다.
- native state schema는 v4이며 exact v2, v3 state를 읽을 수 있다.

## 28. Model Gateway

Pi Worker는 model API key나 local inference endpoint credential을 직접 받지 않는다.

```text
Pi Worker
    │ stable Model binding + TurnAuthority
    ▼
Model Gateway
├── vLLM
├── llama.cpp
├── OpenAI-compatible LAN endpoint
└── custom inference service
```

Model Gateway 책임:

- 사용자별 model allowlist
- context/token 제한
- quota
- streaming normalization
- retry 정책
- endpoint credential
- audit metadata
- cancellation
- reasoning option normalization
- provider request ID capture
- partial stream state classification

### 28.1 Model call effect

model call도 외부 effect로 취급한다.

```text
Session DO: model effect prepared
      ↓
Model Gateway request dispatch
      ↓
provider stream
      ↓
complete response settlement
```

partial stream은 기본적으로 durable assistant message로 확정하지 않는다. client에는 ephemeral `model.delta`를 보낼 수 있지만, provider 응답을 완전히 settle하기 전에는 replay semantics가 불확실함을 유지한다.

### 28.2 Retry policy

기본 규칙:

- request가 provider에 dispatch되기 전 transport failure → retry 가능
- provider가 idempotency/request-resume contract를 제공하고 검증됨 → 해당 contract에 따라 retry 가능
- 일부 output token을 이미 수신한 뒤 connection loss → 기본 자동 재요청 금지
- uncertain provider charge/request는 audit에 기록
- recovery 시 사용자가 다시 시도할 수 있으나 이전 partial output과 새 output을 하나의 응답으로 조용히 합치지 않음

### 28.3 Deferred/batch provider

provider가 durable request ID와 fetch semantics를 제공하면 `providerRequestId`를 EffectRecord에 저장하고 restart 후 fetch/resume할 수 있다.

### 28.4 Native admission state 보존

- native quota limit은 tenant/user별 outstanding reservation 합의 상한이다. Session projection이 release 또는 consume한 reservation은 합에서 빠지므로 누적 예산이 아니다. 추론된 기본 예산이나 무제한 quota는 두지 않는다.
- Session projection은 Session settlement가 없으면 held, dispatchAttempt 0의 failed recovery settlement면 release, 검증된 성공 terminal이면 그 usage로 consume이다. 그 밖의 settlement(dispatch 뒤 실패, interrupted, error settlement)는 final이지만 사용량을 증명하지 못하므로 reservation 전체를 consume한 것으로 기록한다. provider가 썼을 수 있는 양을 적게 세지 않으면서, 나중에 이를 정산할 경로가 없는 reservation이 outstanding으로 영구히 남지 않게 한다. 이전 build가 같은 settlement에 대해 기록한 held projection은 같은 settlement를 다시 Reconcile하면 consume으로 바뀐다.
- invocation의 grant, reservation, projection은 그 invocation을 가리키는 모든 grant가 settled retention(기본 1시간, 최대 7일) 이상 전에 만료됐고, reservation이 있으면 그 projection이 final(release 또는 consume)일 때 함께 정리한다. held이거나 projection이 없는 reservation은 grant와 함께 남고 outstanding으로 계속 계산된다. retention 동안 settled reservation은 Admit replay, reservation 조회, Reconcile replay로 읽을 수 있다.
- fence는 어떤 grant도 가리키지 않고, 마지막 기록 뒤 grant 최대 수명(24시간)과 settled retention을 합한 시간이 지난 경우에만 제거한다.
- native state schema는 v3이며 exact v1/v2 state를 읽을 수 있다.

## 29. Capability Model

Pi Worker에 서비스 접근 권한을 제공하되, 장기 bearer token을 Worker env에 직접 넣지 않는다.

### 29.1 Stable Broker Binding

Dynamic Worker `env`에는 stable RPC binding만 전달한다.

```text
Pi Worker
├── STATE
├── WORKSPACE
├── MODEL
├── MCP
├── EXECUTOR
├── ARTIFACTS
└── EVENTS
```

이 binding 자체는 다른 session/workspace identity를 문자열로 선택하는 API를 제공하지 않는다.

### 29.2 Turn Authority

실제 요청 권한은 current turn마다 Session DO가 발급하는 opaque authority에 묶인다. TurnAuthority를 발급하고 갱신하는 주체는 Session DO 하나다. SessionHost와 Pi Worker는 shared shard 안에서 실행되므로(§47.4) authority를 만들거나 연장할 수 없다.

```ts
interface TurnAuthorityClaims {
  tenantId: string;
  userId: string;
  sessionId: string;
  workspaceId?: string;
  turnId: string;

  runtimeRevision: string;

  permissions: string[];

  turnLeaseGeneration: number;
  placementGeneration: number;
  authorizationGeneration: number;
  policySnapshotDigest: string;
  emergencyOverlayDigest: string;

  issuedAt: number;
  expiresAt: number;
}
```

claims는 opaque RPC object/handle 안에만 존재한다. Extension과 SessionHost에 claims JSON 자체를 권한 token으로 주지 않는다.

### 29.3 검증

Broker는 최소 다음을 확인한다.

```text
signature/opaque handle validity
AND service binding match
AND current session status
AND current turn ID
AND current turn lease generation
AND current agent placement generation
AND current authorization generation
AND policy snapshot digest와 emergency overlay digest match
AND runtime revision permitted
AND expiresAt not passed
AND requested operation permission
AND workspace/resource scope match
```

effect 실행에는 TurnAuthority와 별도로 그 effect의 현재 dispatch permit(§35.1.1)이 필요하고, engine 실행에는 engine-step grant(§9.2.1)가 필요하다. 어느 것도 다른 것을 대신하지 않는다.

### 29.4 Generation 회전

정상 policy 변경과 긴급 fencing은 서로 다른 축이다([ADR-008]).

| 값 | 위치 | 바뀌는 시점 | 효과 |
|---|---|---|---|
| `policySnapshotDigest` | Runtime Revision(불변). Session state가 active revision의 값을 가진다 | 새 Runtime Revision activation(turn 경계, §12.3) | 정상 policy 변경 |
| `authorizationGeneration` | Session state(단조 증가) | ACL revoke, credential incident, emergency tightening 즉시 | 이전 generation에 결속된 authority, grant, permit을 모두 거부 |
| `emergencyOverlayDigest` | Session state | emergency overlay 변경. `authorizationGeneration`과 함께 회전 | 실효 policy = snapshot ∩ overlay |
| `turnLeaseGeneration` | TurnLease | turn lease rotation | 이전 lease owner의 요청 거부 |
| `placementGeneration` | Session state | agentd/shard 재배치, shard 장애 | 이전 shard의 요청 거부(§34.3) |
| `sandboxGeneration` | Session state | sandbox 교체 또는 quarantine | 이전 sandbox의 commit/settlement 거부 |

규칙:

- overlay는 active turn을 더 좁힐 수만 있고 넓힐 수 없다. 완화는 다음 turn 경계에서만 적용한다.
- generation 회전 뒤 신뢰된 reconciler는 이미 dispatch된 effect에 대해 settlement 전용 권한을 받을 수 있지만 새 dispatch를 admission할 수 없다.

다음 상황에서 관련 generation을 증가시켜 stale authority를 거부한다.

- agent shard crash/compromise 의심
- session re-placement
- runtime activation
- admin emergency policy change
- workspace ownership/security change
- credential/security incident

### 29.5 장기 session

Session이 수 시간/수일 지속되어도 Dynamic Worker를 다시 만들지 않고 capability TTL을 갱신하기 위해 env bearer token을 교체할 필요가 없어야 한다.

stable binding은 유지하고 매 turn 새 TurnAuthority를 사용한다.

### 29.6 금지 규칙

- extension이 전달한 `tenantId`, `workspaceId`, `sessionId`를 권한 판단 근거로 사용 금지
- capability/authority 원문 로그 금지
- 다른 service binding으로 authority 재사용 금지
- stale generation 허용 금지
- admin credential을 shard에 주입 금지

### 29.7 Turn 내 Authority 갱신

TurnAuthority의 TTL은 effect 실행 시간의 상한이 아니다.

규칙:

- TTL은 **신규 broker call admission**의 상한이다. 이미 dispatch된 effect의 외부 진행은 authority 만료로 중단되지 않는다.
- SessionHost는 turn이 진행 중이고 turn lease와 각 generation이 유효한 동안 만료 전에 Session DO에 TurnAuthority 갱신(renewal)을 요청할 수 있다. 새 authority는 Session DO만 발급한다. renewal은 동일 `turnId`, 동일 generation 집합, 동일 `policySnapshotDigest`/`emergencyOverlayDigest`에 대해서만 허용한다.
- effect settlement 호출은 최초 authority의 wall-clock 만료가 아니라 현재 turn lease generation, placement generation, authorization generation, `effectId`/`invocationId`/dispatch attempt 일치로 검증한다. 예를 들어 30분짜리 native command의 settle은 갱신된 authority로 수행한다.
- lease가 invalid하거나 generation이 회전된 경우 renewal은 거부된다. fencing이 항상 우선한다.
- turn 전체 wall-clock 상한은 `maxTurnWallClock` 정책으로 별도 관리하며 authority TTL과 혼동하지 않는다.
- reference state app에서 신규 broker call admission을 제한하는 만료 시각은 active turn lease의 만료 시각이며, 그 갱신은 §34의 `renew-lease`다. 갱신은 generation과 event sequence를 바꾸지 않는다.

## 30. Network Policy

Native sandbox의 기본 network policy는 `none`이다. 설정 schema는 `network.defaultMode`에 `none`만 받으며 생략할 수 없다(§45).

```yaml
network:
  defaultMode: none
```

지원 모드:

| 모드 | 설명 |
|---|---|
| `none` | loopback 이외 차단 |
| `mcp-only` | MCP Gateway/proxy만 허용 |
| `lan-allowlist` | 등록된 내부 destination만 허용 |
| `proxy` | egress proxy만 접근 가능 |
| `custom` | 관리자 정의 signed policy |

### 30.1 Backend별 적용

NsJail:

```text
NET namespace
+ executord-created veth when needed
+ host nftables/proxy
```

Docker:

```text
private container network namespace
+ dedicated bridge/netns
+ host nftables/proxy
```

Firecracker:

```text
no NIC for mode=none
or TAP
+ host netns
+ nftables/proxy
```

### 30.2 DNS

DNS도 policy enforcement boundary의 일부다.

- sandbox가 arbitrary resolver를 직접 지정할 수 없어야 함
- hostname allowlist를 IP direct access로 우회하지 못하게 destination IP를 검증
- DNS rebinding/TTL 변화에 대해 connection 시점 destination validation 수행
- proxy mode에서는 sandbox가 external DNS를 직접 사용할 필요가 없도록 구성

### 30.3 Network policy digest

resolved network policy를 canonicalize하여 digest를 sandbox cache key에 포함한다.

policy가 바뀌면 기존 sandbox가 더 넓은 egress를 계속 보유하지 않도록 drain/recreate 또는 host firewall 즉시 갱신을 수행한다.

### 30.4 NsJail `pasta`

NsJail의 userland networking은 development/rootless 모드에 사용할 수 있지만, reference production security policy는 host firewall/proxy가 최종 egress authority가 되는 구성을 사용한다.

## 31. Secret 관리

Secret 원문은 Pi prompt, extension config, 일반 Worker environment에 저장하지 않는다.

```text
Extension
    │ secret handle
    ▼
Credential Broker
    │ authorized use
    ├── HTTP header injection
    ├── MCP credential
    ├── invocation env/file
    └── short-lived credential
```

### 31.1 Exposure class

지원 exposure:

- `proxy-only`
- `gateway-header`
- `sandbox-env`
- `sandbox-file`
- `short-lived-token`

`proxy-only`가 기본 권장이다.

### 31.2 Sandbox secret

사용자 코드가 raw secret을 반드시 필요로 하는 경우에만 invocation 단위 env/file 노출을 허용한다.

규칙:

- secret은 sandbox cache image/rootfs에 포함하지 않음
- process spawn 직전에 주입
- command 종료 후 temporary file 삭제
- env secret을 sandboxd persistent environment에 남기지 않음
- core dump 기본 비활성화
- debug stdout/stderr redaction은 best-effort일 뿐 security boundary로 간주하지 않음
- raw secret exposure는 audit event 필수

### 31.3 Cache isolation

raw secret을 보았던 sandbox는 `secretExposureClass`를 cache key에 포함한다. 정책에 따라 invocation 종료 후 반드시 destroy할 수 있다.

## 32. Artifact Service

Workspace와 artifact를 구분한다.

```text
Workspace
├── source files
├── temporary project files
└── mutable project state

Artifact Store
├── PDF
├── PPTX
├── XLSX
├── images
├── archives
└── large final output
```

Artifact API:

```ts
interface ArtifactService {
  createFromWorkspace(
    capability: WorkspaceCapability,
    path: string,
    metadata: ArtifactMetadata,
  ): Promise<ArtifactRef>;

  open(
    capability: ArtifactCapability,
    artifactId: string,
  ): Promise<ReadableStream>;

  delete(
    capability: ArtifactCapability,
    artifactId: string,
  ): Promise<void>;
}
```

Artifact 생성도 invocation/effect ID를 가져 duplicate request가 동일 artifact를 중복 생성하는 문제를 줄인다.

Artifact download는 tenant/session/workspace ACL을 검증한 후에만 허용한다.

Artifact는 retention/quota/GC 정책을 가진다. Workspace blob과 artifact object를 같은 논리 namespace로 취급하지 않는다.

## 33. Session 요청 흐름

### 33.1 Session 생성

```text
1. Client → platformd: session 생성 요청

2. platformd:
   ├── authentication
   ├── tenant/ACL 확인
   ├── workspace 확인
   ├── extension resolve
   ├── Registry security assessment 적용
   ├── configuration snapshot
   ├── native package requirement 합성
   ├── ExecutionEnvironmentRevision resolve
   ├── execution backend resolve
   ├── Agent Isolation resolve
   └── Runtime Revision candidate 생성/검증

3. Session DO 생성
   ├── RuntimePointer.activeRevision 설정
   ├── placementGeneration 초기화
   └── policySnapshotDigest, authorizationGeneration, emergencyOverlayDigest 초기화

4. Scheduler가 agentd shard 선택

5. agentd가 target workerd shard 확보

6. SessionHost가 Dynamic Worker 생성

7. Pi AgentEngine + extension initialization

8. health check 후 session ready
```

### 33.2 Turn 실행

```text
1. Client → POST /v1/sessions/{sessionId}/turns + Idempotency-Key

2. Session DO (turn admission):
   ├── request dedup (§36.13)
   ├── turn ID와 enqueue sequence 할당
   ├── active turn이 없으면 active, 있으면 queued (§34.1)
   ├── turn lease generation 할당. lease는 turn이 active가 될 때 발급 (queued turn은 promotion 때, §34)
   ├── platform-owned genesis checkpoint commit (§9.2.2)
   ├── turn.accepted durable event commit
   └── opaque TurnAuthority 발급 (§29.2)

3. SessionHost: active runtime identity 확인

4. engine step loop (§9.2.1):
   ├── Session DO: engine-step grant + committed checkpoint + 미소비 settlement
   ├── AgentEngine.step()
   └── Session DO: boundary 하나를 원자적으로 commit

5. boundary = effect_request:
   ├── Session DO: EffectRecord(prepared) + preparation permit (4의 commit과 같은 transaction)
   ├── Session DO: EffectRecord(dispatched) + dispatch permit (§35.1.1)
   ├── broker: start claim 소비 (§35.1.2)
   ├── Model Gateway / ExecutionProvider / MCP / Workspace 호출
   ├── client에는 ephemeral model.delta, tool.stdout 등 가능
   ├── external invocation ledger/commit 확인 → externally_committed
   ├── Session DO: EffectRecord(settled)
   └── 4로 돌아감 (settlement를 다음 step에 주입)

6. boundary = turn_complete 또는 turn_error:
   └── terminal turn status와 turn.completed 또는 turn.failed를 durable commit

7. turn lease release, 다음 FIFO head를 같은 transaction에서 평가하고 active가 되는 head에 lease 발급 (§34, §34.1)

8. client stream에 terminal event 전달
```

### 33.3 Durable event와 ephemeral stream

모든 token delta를 durable journal에 저장할 필요는 없다.

Durable event 최소 집합:

```text
turn.accepted
model.effect.prepared
model.settled
tool.effect.prepared
tool.externally_committed
tool.settled
turn.needs_confirmation
turn.completed
turn.failed
turn.aborted
```

`model.delta`, `tool.stdout`, `tool.stderr`, `tool.lease.waiting`은 ephemeral stream일 수 있다. reconnect 후 durable state snapshot과 event cursor를 통해 현재 상태를 복원한다.

## 34. Turn 동시성

하나의 session은 한 시점에 하나의 active turn만 가진다.

```ts
interface TurnLease {
  turnId: string;
  ownerAgentd: string;
  ownerShard: string;
  leaseGeneration: number;
  placementGeneration: number;
  authorizationGeneration: number;
  issuedAt: number;
  expiresAt: number;
}
```

Turn lease 수명(reference state app):

- lease TTL(`turnLeaseTTLms`)은 1 ms 이상 5분 이하이고, turn wall-clock 상한(`maxTurnWallClockMs`)은 기본 2시간으로 TTL보다 길고 24시간 이하다. 두 값은 trusted host policy `CIRCULUSD_STATE_ADMISSION_POLICY`로 주어진다(§45). 이 policy가 malformed이면 Session cell은 turn planning과 모든 Session command를 `FAILED_PRECONDITION`으로 거부하고 read는 계속 응답한다.
- lease는 turn이 active가 될 때 발급하고, activation 시각 + `maxTurnWallClockMs`를 그 turn의 wall-clock deadline으로 기록한다. queued turn은 promotion 시각부터 TTL을 받으므로 queue에서 기다리는 동안 lease가 만료되지 않는다. queued turn에 기록된 lease 필드는 admission lease 기록일 뿐이다. admission과 동시에 active가 되는 turn도 activation 시각부터 TTL을 받는다. admission 요청의 `leaseExpiresAt`는 admission lease 기록일 뿐이며 발급되는 lease를 정하지 않는다. trusted policy가 없으면 `session-turn:admit` ingress는 admission을 거부한다.
- 현재 lease holder는 broker 연산 `renew-lease`로 lease를 갱신한다. exact fence(현재 generation 집합)가 일치하고 lease가 아직 만료되지 않았어야 한다. 새 만료 시각은 `max(현재 만료, min(now + TTL, wall-clock deadline))`이며, 갱신은 lease를 줄이지 않는다. lease가 이미 deadline에 닿았거나 trusted policy가 없으면 거부한다. 갱신은 fence와 event sequence를 바꾸지 않으므로 이미 발급된 grant와 permit은 유효하게 남는다. lease rotation도 deadline을 넘을 수 없다.
- lease holder는 owner가 준 만료 시각을 turn 시작 시 한 번만 자신의 시계에 대응시키고, 그 뒤의 갱신·만료 일정은 monotonic clock으로 잡는다(SHOULD). 갱신 receipt는 owner 시계 기준으로 만료 시각이 늘어난 만큼만 로컬 만료를 늦춘다. 따라서 host wall clock이 turn 도중 앞이나 뒤로 조정되어도 갱신이 owner의 만료 뒤로 밀리거나 유효한 lease가 만료로 처리되지 않는다. 갱신 요청 하나는 자체 timeout으로 제한하고, timeout된 요청은 같은 operation key로 다시 보낸다. turn 시작 시점에 host와 owner의 시계가 어긋나 있는 경우는 이 규칙으로 보정되지 않는다.
- lease는 turn이 active가 될 때 발급하고, activation 시각 + `maxTurnWallClockMs`를 그 turn의 wall-clock deadline으로 기록한다. queued turn은 promotion 시각부터 TTL을 받으므로 queue에서 기다리는 동안 lease가 만료되지 않는다. queued turn에 기록된 lease 필드는 admission lease 기록일 뿐이다.
- 현재 lease holder는 broker 연산 `renew-lease`로 lease를 갱신한다. exact fence(현재 generation 집합)가 일치하고 lease가 아직 만료되지 않았어야 한다. 새 만료 시각은 `max(현재 만료, min(now + TTL, wall-clock deadline))`이며, 갱신은 lease를 줄이지 않는다. lease가 이미 deadline에 닿았거나 trusted policy가 없으면 거부한다. 갱신은 fence와 event sequence를 바꾸지 않으므로 이미 발급된 grant와 permit은 유효하게 남는다. lease rotation도 deadline을 넘을 수 없고, 갱신과 같이 만료된 lease나 abort가 요청된 turn에는 거부되며, trusted policy가 있으면 새 만료 시각은 now + TTL을 넘을 수 없다.
- 갱신 receipt는 operation key로 replay된다. wall-clock deadline에 닿은 lease가 만료되면 그 turn은 더 이상 새 broker call을 받을 수 없다.

### 34.1 Admission policy

동일 session에 동시에 여러 입력이 들어오면 durable queue에 넣는다. turn queue는 Session DO가 할당한 단조 증가 enqueue sequence의 strict FIFO다([ADR-009]).

- timestamp와 caller priority는 순서를 정하지 않는다.
- 같은 Idempotency-Key의 멱등 재시도는 새 sequence를 할당하지 않는다.
- 취소된 head(§34.4)는 transaction 안에서 `aborted`로 건너뛴다. trusted turn lease policy가 있으면 lease를 activation 때 발급하므로 queue 대기 중 lease 만료로 건너뛰지 않는다. policy가 없을 때에만 activation 전에 admission lease가 만료된 head를 `aborted`로 건너뛴다(§15.3).
- `confirm` effect가 `blocked`인 turn(`needs_confirmation`)은 해소될 때까지 유일한 active turn으로 남고, 뒤의 turn은 queue에서 기다린다.

**예약:** admission policy 선택 key `sessions.concurrentTurnPolicy`(`queue` | `reject` | `cancel-previous`)는 설정 schema(§45)에 없다. 이 key가 정의되기 전까지 admission은 `queue` 동작만 가진다. `cancel-previous`를 도입할 때는 이전 turn에 abort 요청을 기록하고 새 turn을 FIFO tail에 넣어야 하며, active turn 두 개를 만들어서는 안 된다.

### 34.2 Fencing

TurnAuthority의 `turnLeaseGeneration`과 Session DO의 현재 generation이 다르면 모든 model/tool/workspace mutation을 거부한다.

lease expiry만 보고 즉시 기존 owner의 side effect가 끝났다고 가정해서는 안 된다. 새 owner는 active EffectRecord를 복구한 뒤 다음 action을 결정한다.

### 34.3 Agent placement

agentd/shard 재배치 시 `placementGeneration`을 증가시킨다.

이전 shard가 늦게 보내는 다음 요청은 거부해야 한다.

- model dispatch
- tool dispatch
- workspace commit settlement
- turn completion
- SSE durable event append

### 34.4 Abort

Abort는 다음을 의미한다.

1. Session DO에 abort requested durable commit
2. 현재 TurnAuthority로 신규 effect admission 금지
3. active model/process에 cancellation 전달
4. active effect를 §35.7에 따라 settle하거나 분류
5. active effect가 없거나 `settled`이면 그 settlement를 abort가 소비하고 terminal `aborted`를 commit

`confirm` effect의 결과를 확정할 수 없으면 effect는 `blocked`, turn은 `needs_confirmation`이 된다. `needs_confirmation`은 terminal이 아니다. abort가 요청된 turn의 blocked effect는 confirmed retry를 받을 수 없으며, 외부 commit 증거 또는 abandon(`blocked → settled`)으로 settle된 뒤 5단계로 `aborted`가 된다. abort는 start claim이 있는 effect의 시작 유예 대기(§35.7)를 줄이지 않는다.

process kill 성공만으로 외부 side effect가 없었다고 가정해서는 안 된다.

Reference state app의 abort 진입점은 broker 연산이다. 세 turn 제어 연산(`renew-lease`, `request-abort`, `finalize-abort`)은 event sequence snapshot이 아니라 turn에 결속되어 lease holder의 effect 전이와 경합하지 않으며, operation key로 원래 receipt를 replay한다.

- `request-abort`는 active turn이면 abort 요청(1단계)을 기록하고, queued turn이면 `cancel_queued_turn`으로 취소를 기록한다. 취소된 queued turn은 FIFO 위치를 유지하다가 head가 될 때 `aborted`로 건너뛴다. 처음 요청한 reason만 남는다. 이미 abort가 요청된 active turn이나 이미 취소된 queued turn에 다른 operation key로 다시 요청하면 상태를 바꾸지 않고 현재 abort 상태(`active`, `needs_confirmation` 또는 `queued`)를 그 key의 receipt로 돌려준다. 그 Session의 broker authority를 가진 caller는 누구나 abort를 요청할 수 있다.
- `finalize-abort`는 abort가 요청된 active turn을 active effect가 없거나 안전하게 settle된 뒤 `aborted`로 종결한다(5단계).
- 현재 구현 상태: Go `stateappbroker.Store`는 세 연산(`RenewTurnLease`, `RequestTurnAbort`, `FinalizeTurnAbort`)을 제공한다. `internal/turncontrol.Runner`는 turn 실행 동안 남은 lease 시간의 약 1/3 시점에 lease를 갱신하고, 갱신이 거부되거나 lease가 만료되거나 wall-clock deadline에 도달하면 turn을 즉시 취소한다(fail closed). `turncontrol.Abort`는 request → 로컬 실행 정지 → finalize 순서로 abort를 중계한다. 다른 operation key의 request가 거부되면 owner의 현재 turn snapshot으로 abort가 이미 기록됐는지 확인한 뒤 정지와 finalize를 이어 가므로, 먼저 기록된 abort가 정지나 finalize 단계에서 실패했더라도 새 key의 재시도로 끝낼 수 있다. finalize operation key는 요청 key가 아니라 turn에 결속하며, finalize가 거부됐을 때는 snapshot에 settle되지 않은 active effect가 있을 때에만 대기 상태로 보고한다. 다만 production Go turn runner와 public abort route(§36.7)가 아직 없어 두 진입점의 실제 호출처는 없다.
- 현재 구현 상태: Go `stateappbroker.Store`는 세 연산(`RenewTurnLease`, `RequestTurnAbort`, `FinalizeTurnAbort`)을 제공한다. `internal/turncontrol.Runner`는 turn 실행 동안 lease의 남은 시간이 약 1/3로 줄었을 때(남은 시간의 1/2에서 2/3가 지난 시점) lease를 갱신한다. state app이 갱신을 거부하거나(stale fence, active가 아닌 turn, 만료된 lease, wall-clock deadline) 갱신 receipt가 유효하지 않거나 lease가 만료되면 turn을 즉시 취소한다(fail closed). transport 오류처럼 lease 상태를 알려 주지 않는 실패는 lease가 남아 있는 동안 같은 operation key로 다시 시도한다. `turncontrol.Abort`는 request → 로컬 실행 정지 → finalize 순서로 abort를 중계한다. 다만 production Go turn runner와 public abort route(§36.7)가 아직 없어 두 진입점의 실제 호출처는 없다.

## 35. Tool Invocation 보장

외부 실행은 exactly-once라고 가정하지 않는다.

### 35.1 Effect sandwich

모든 외부 effect는 기본적으로 다음 구조를 따른다.

```text
TX(Session DO):
  effect prepared: "about to execute X with invocation I/request digest D"
        │
        ▼
TX(Session DO):
  dispatch attempt N 기록 + durability barrier → dispatch permit
        │
        ▼
TX(Session DO):
  start claim(I, D, N) — attempt당 한 번만 성립
        │
        ▼
external uncertain window
        │
        ▼
external service ledger/commit if available
        │
        ▼
TX(Session DO):
  result + external commit id + next durable state
```

#### 35.1.1 Dispatch permit

`prepared`는 유효한 dispatch permit이 한 번도 존재하지 않았음을 뜻한다([ADR-002]). preparation permit은 준비를 증명할 뿐 외부 I/O를 허가하지 않는다.

외부 I/O 전에 Session DO는 active turn, effect, request digest, service binding, 모든 generation을 검증하고, 다음 dispatch attempt를 원자적으로 기록하고, durable storage barrier를 기다린 뒤에만 opaque dispatch permit을 반환한다. permit은 다음에 결속된다.

| 묶음 | 항목 |
|---|---|
| identity | tenant, user, session, turn, effect, invocation ID |
| request | request digest, service, operation, replay policy, parent operation ID/ordinal |
| attempt | dispatch attempt |
| fencing | turn lease, placement, sandbox, authorization generation |
| 시간 | 이 admission을 시작할 수 있는 deadline |

- 모든 broker는 현재 permit과 정확히 일치하지 않는 요청을 거부한다.
- deadline은 새 admission의 상한이며, 이미 시작된 effect의 실행 시간 상한이 아니다.
- durable `dispatched` state는 외부 I/O가 일어났을 수도 있고 아닐 수도 있음을 뜻한다. permit 발급 뒤의 crash는 replay policy와 외부 ledger로만 분류하며(§35.7), process 상태에서 추론하지 않는다.

#### 35.1.2 Start claim

broker는 Session dispatch permit을 service adapter에 직접 넘기지 않는다.

- broker는 먼저 Session DO에서 원자적이고 durable한 single-start claim을 소비한다. claim은 effect, invocation ID, request digest, dispatch attempt, platform request ID, provider route, command digest에 결속되며 dispatch permit deadline 전에만 성립한다.
- 같은 attempt의 claim은 한 번만 fresh하다. 같은 attempt를 다시 claim하면 최초 receipt를 재생하지만 두 번째 provider start를 허가하지 않는다.
- broker는 fresh claim의 receipt를 process-local sealed value로 감싸 adapter에 전달한다. 이 값의 zero value는 I/O를 허가할 수 없다. Model, MCP, reference adapter는 이 값을 immutable subordinate command와 비교하는 데에만 열 수 있으며 다른 start authority를 만들 수 없다.
- opaque Session bearer는 검증 직후 제거한다. subordinate command에 저장하거나 provider에 전달하지 않는다.
- start claim은 복구 결정이 그 effect를 종결한 뒤에도 같은 attempt의 중복 dispatch를 계속 막는다. 재시도는 항상 attempt + 1의 새 dispatch permit과 새 start claim을 사용한다.

### 35.2 Invocation ID

모든 외부 tool call은 globally unique invocation ID를 가진다.

예:

```text
sess_... / turn_... / effect_... / invocation_...
```

ID 자체에 secret이나 사용자 입력을 넣지 않는다.

### 35.3 Replay policy

| Mode | 의미 | Recovery |
|---|---|---|
| `safe` | 반복 실행해도 side effect 없음 | 자동 replay 가능 |
| `idempotency-key` | target이 invocation key를 dedup | 같은 key로 replay 가능 |
| `never` | 중복 실행 위험이 큼 | uncertain이면 synthetic interruption/실패 |
| `confirm` | 자동 판단 금지 | user confirmation 필요 |

manifest에서 side-effecting tool의 replay mode가 없으면 설치/Runtime Revision 생성에 실패한다.

### 35.4 Broker result ledger

가능한 서비스는 invocation ledger를 durable하게 유지한다.

```ts
interface InvocationResultRecord {
  invocationId: string;
  requestDigest: string;
  service: string;
  operation: string;
  dispatchAttempt: number;
  platformRequestId?: string;
  providerRouteDigest: string;
  status: "absent" | "inflight" | "committed" | "failed" | "unknown";
  externalProviderRequestId?: string;
  externalCommitId?: string;
  resultRef?: string;
}
```

ledger 상태는 dispatch attempt 단위로 정의하며 어휘는 다음 다섯 값뿐이다. record가 없다는 판정은 항상 `absent`로 부른다.

| 상태 | 의미 |
|---|---|
| `absent` | 그 attempt에 대한 `inflight` tombstone도 terminal fact도 없다. prepare만 된 immutable command는 `absent`다 |
| `inflight` | start claim 뒤 기록된 tombstone이 있고 terminal fact는 없다. provider I/O가 시작되었을 수 있다 |
| `committed` | provider commit fact가 있다(external commit ID, result reference) |
| `failed` | provider가 side effect 없는 확정 실패를 보고했다 |
| `unknown` | provider 결과를 확정할 수 없음이 기록되었다 |

동일 invocation ID + 다른 request digest는 재사용 공격 또는 corruption으로 취급한다.
provider command는 Session start claim 전에 subordinate ledger에 immutable하게
prepare하고 canonical command digest로 결속한다. exact replay만 같은 record를
사용할 수 있고 service, operation, attempt, platform request ID 또는 route를 바꾼
relabel은 provider I/O 전에 거부한다. claim 후에는 `inflight` tombstone을 먼저
기록하며 provider acceptance, terminal result 및 `unknown` fact는 그 뒤에만
추가한다. provider 호출 중 ledger lock을 유지하거나 adapter 내부에서 동일
attempt를 자동 재시도해서는 안 된다. Session이 발급한 opaque dispatch/start
bearer는 subordinate command나 observation에 저장하거나 provider에 전달하지 않고,
검증 직후 제거한다.

### 35.5 Workspace mutation

Workspace DO commit transaction이 invocation ledger와 new revision을 함께 기록한다. 따라서 Workspace commit 성공 후 Session DO settle 전 crash가 나도 조회로 복구할 수 있다.

### 35.6 Native command 자체의 side effect

workspace 내부 파일 변경은 Workspace DO commit으로 deduplicate할 수 있지만, command가 network를 통해 외부 시스템을 변경한 경우 workspace ledger만으로는 중복을 막을 수 없다.

예:

```text
python script
└── 내부 Git server에 mutation
```

이 경우 tool manifest는 `safe`가 될 수 없고, 외부 system의 idempotency key 또는 `confirm`/`never` 정책이 필요하다.

### 35.7 Crash recovery decision

복구는 effect state에서 시작한다.

| Effect state | 결정 |
|---|---|
| `prepared` | dispatch permit이 존재한 적이 없으므로 외부 I/O는 없었다. abort가 요청됐으면 `settled`(실행 전 취소). 아니면 정상 dispatch를 진행하며, 만료된 preparation은 새 preparation permit으로 갱신한다 |
| `dispatched` | 현재 dispatch attempt의 외부 ledger를 조회하고 아래 표를 따른다 |
| `externally_committed` | settlement만 재개한다. 외부 effect 재실행 금지 |
| `blocked` | user confirmation을 기다린다. confirmed retry → attempt + 1. 외부 commit 증거 → `externally_committed`. 명시적 abandon 또는 abort → `settled`(`abandoned`) |
| `settled` | 이미 결정되었다. 같은 복구 연산의 exact replay는 최초 durable receipt만 반환한다 |

`dispatched` effect의 결정은 현재 attempt의 ledger 상태(§35.4), replay policy, 그 attempt의 start claim 존재 여부로 정해진다. 기호:

- `C` — 외부 commit ID와 result를 대조한 뒤 `externally_committed`로 전이하고 settlement만 수행(settle_only)
- `F` — `error`로 settle
- `W` — 전이하지 않고 외부 fact를 기다린다
- `R` — 같은 attempt를 다시 시작하지 않고 attempt + 1로 재시도를 예약한다. invocation ID와 request digest는 유지한다. **turn abort가 요청됐으면 `I`**
- `I` — `interrupted_unknown`으로 settle
- `B` — effect를 `blocked`로, turn을 `needs_confirmation`으로 전이
- `W⇒x` — 신뢰 시각 T가 D + G보다 이르면 `W`, 그 뒤에는 `x`
- `W; abort: W⇒x` — abort가 요청되지 않았으면 `W`. 요청됐으면 `W⇒x`

여기서 D는 현재 attempt의 dispatch permit deadline, G는 시작 유예(start grace)다.

| Start claim | Ledger | `safe` | `idempotency-key` | `confirm` | `never` |
|---|---|---|---|---|---|
| 없음 | `absent` | `R` | `R` | `B` | `I` |
| 없음 | `unknown` | `R` | `R` | `B` | `I` |
| 없음 | `inflight` | `W; abort: W⇒I` | `W; abort: W⇒I` | `W; abort: W⇒B` | `W; abort: W⇒I` |
| 없음 | `committed` | `C` | `C` | `C` | `C` |
| 없음 | `failed` | `F` | `F` | `F` | `F` |
| 있음 | `absent` | `W⇒R` | `W⇒R` | `W⇒B` | `W⇒I` |
| 있음 | `unknown` | `W⇒R` | `W⇒R` | `W⇒B` | `W⇒I` |
| 있음 | `inflight` | `W; abort: W⇒I` | `W; abort: W⇒I` | `W; abort: W⇒B` | `W; abort: W⇒I` |
| 있음 | `committed` | `C` | `C` | `C` | `C` |
| 있음 | `failed` | `F` | `F` | `F` | `F` |

`inflight` tombstone은 start claim 뒤에만 기록되므로(§35.4) "start claim 없음 + `inflight`"는 정상 경로에서 생기지 않는다. 이 조합은 start claim이 있는 행과 같이 처리한다. abort가 요청된 `inflight`는 D + G가 지난 뒤 같은 policy의 `unknown` 행으로 처리하며, 이때 `R`은 abort 때문에 `I`가 된다.

규칙(MUST):

- **신뢰 시각.** T는 복구 결정을 commit하는 Session DO transaction의 시각이다. caller가 보낸 시각을 이 판정에 쓰지 않는다.
- **시작 유예.** G는 D 이전에 소비된 start claim의 provider 시작 fact가 ledger에 나타날 수 있는 최대 지연을 덮어야 한다. v0.3은 G를 6분으로 고정한다: dispatch consumer가 claim 뒤 starter를 실행하는 최대 시간 5분에, starter의 fact 기록과 broker·Session DO 사이 시계 차이를 덮는 여유 1분을 더한 값이다. 이 5분은 dispatch consumer가 claim을 요청한 시점부터 센다: consumer는 claim 응답을 받는 데 쓴 시간을 starter 실행 시간에서 MUST 빼고, 남은 시간이 없거나 caller 요청 시각에 그 경과 시간을 더한 값이 D에 이르렀으면 starter를 호출하지 않는다. 그 attempt는 claim만 소비된 채 남아 D + G 뒤의 복구 결정으로 종결된다. broker와 Session DO는 같은 G를 MUST 사용한다. start claim이 있고 ledger가 `absent` 또는 `unknown`이면 T가 D + G를 지나기 전에는 결정하지 않고 외부 fact를 기다린다. abort 요청도 이 대기를 줄이지 않는다.
- **attempt별 start claim.** Session DO는 (effect, attempt)마다 start claim 기록을 하나씩 보존한다. 종결된 attempt의 기록은 history archive(§15.2.1) 뒤에도 남으며, 같은 attempt의 claim 재요청은 원래 receipt의 replay 또는 conflict로만 응답한다.
- **turn lease와의 관계.** G는 turn lease 최대 TTL(5분, §34)보다 길다. 따라서 `R`(attempt + 1 예약)은 그동안 lease를 `renew-lease`로 갱신하지 않으면 lease 만료로 실패할 수 있고, 갱신도 turn의 wall-clock deadline을 넘을 수 없다. 이 경우 effect state는 바뀌지 않고, abort를 요청하면 `I`로 종결된다.
- **같은 attempt 재시작 금지.** `R`은 새 preparation permit, 새 dispatch permit, 새 start claim을 갖는 attempt + 1을 예약한다. 재시도 permit의 deadline은 T보다 뒤이고 turn lease 만료 시각을 넘지 않아야 한다. 예약할 수 없으면(lease 만료 등) 결정은 실패하고 effect state는 바뀌지 않는다.
- **start claim 유지.** start claim은 복구 결정 뒤에도 같은 attempt의 중복 dispatch를 계속 막는다.
- **외부 fact 우선.** ledger가 `committed` 또는 `failed`이면 start claim, 시각, abort와 무관하게 그 fact를 따른다.
- **늦은 fact.** effect가 `settled`가 된 뒤 도착한 외부 fact는 그 effect를 되돌리지 않는다. 그 fact는 audit과 reconciliation 기록으로만 남는다. 이전 attempt에 대한 늦은 fact도 현재 attempt의 결정을 바꾸지 않는다. `blocked` effect에 도착한 `committed` fact는 외부 commit 증거로 처리한다.
- **workspace.** service가 workspace이면 `absent`를 근거로 `R`을 적용하기 전에 §18.4의 lease/generation fencing을 확인한다.
- **멱등.** 같은 복구 연산의 재시도는 같은 결정과 같은 durable receipt를 반환한다.

subordinate ledger의 terminal fact를 Session에 반영하는 reconciler는 provider
start API를 갖지 않는다. 먼저 현재 Session recovery decision을 얻고,
`settle_only`일 때에만 exact dispatch attempt, external commit ID, result/error와
settlement digest를 대조한 뒤 settle한다. 이미 settled인 exact replay는 최초
durable receipt만 반환하며 provider 조회나 호출, 두 번째 settlement transition을
수행하지 않는다. generation이 회전된 stale reconciler는 이 경로에서도 거부되고,
fresh recovery actor가 보존된 subordinate fact로 settlement만 재개한다.

### 35.8 Model effect

모델 호출도 같은 기본 구조를 따르되 partial stream은 자동 재실행에 특히 주의한다. provider가 durable request/result retrieval을 지원하지 않으면 partial-response crash는 일반적으로 uncertain effect다.

development/reference model adapter는 `model.generate` Session command를 먼저
subordinate ledger에 prepare하고, fresh sealed Session start claim을 소비한 뒤에만
한 번의 provider dispatch를 수행한다. 별도의 model dispatch claim이나 provider
start program counter를 만들지 않는다. provider acceptance는 terminal보다 먼저
기록하고 normalized stream을 bounded하게 끝까지 소비한 뒤 committed, failed 또는
unknown observation을 기록한다. 이 adapter의 process-local ledger 결과는 production
durability나 provider result retrieval 증거로 취급하지 않는다.

## 36. Public API

Public API는 resource identity, idempotency, durable event replay를 일관되게 지원해야 한다.

**현재 구현 상태:** 이 절의 route 가운데 reference 구현의 public handler가 제공하는 것은 `POST /v1/sessions/{sessionId}/turns`(§36.5)와 `GET /v1/sessions/{sessionId}/events`(§36.6) 둘이다. 나머지 route는 목표 상태이며, 현재 handler는 그 path에 `404 not_found`(`ROUTE_NOT_FOUND`)로 응답한다. 구현된 두 route는 header와 body를 검사하기 전에 caller를 인증한다. credential이 없거나 알 수 없거나 만료·폐기되었으면 `WWW-Authenticate: Bearer` header와 함께 `401 unauthenticated`(`AUTHENTICATION_REQUIRED`)로, credential은 유효하지만 route에 필요한 scope가 없으면 `403 permission_denied`(`ACCESS_DENIED`)로, credential store나 authorizer를 확인할 수 없으면 `500 internal`(`INTERNAL_ERROR`)로, 인증 중에 client가 요청을 취소하면 `408 aborted`(`REQUEST_CANCELED`)로 응답한다. 두 route의 그 밖의 관찰 가능한 동작은 각 절의 "Reference 구현 동작"에 적는다.

### 36.1 Capabilities

```http
GET /v1/capabilities
```

응답:

- 허용 Agent Isolation policy/profile
- NsJail availability와 unavailable reason
- Docker availability와 unavailable reason
- Firecracker/KVM availability와 unavailable reason
- available ExecutionEnvironmentRevision/profile
- resource profile
- installed extension
- model/MCP availability

### 36.2 사용자 기본 설정

```http
PUT /v1/users/me/preferences
Content-Type: application/json
```

```json
{
  "defaultExecutionBackend": "docker",
  "preferredAgentIsolation": {
    "processScope": "shared",
    "outerIsolation": "none"
  },
  "defaultExtensions": [
    {
      "id": "official/pdf",
      "version": "1.4.2"
    }
  ]
}
```

### 36.3 Workspace 생성

```http
POST /v1/workspaces
Idempotency-Key: <opaque-key>
Content-Type: application/json
```

```json
{
  "name": "algorithm-project",
  "defaultExecutionBackend": "nsjail",
  "sandboxScope": "auto"
}
```

### 36.4 Session 생성

```http
POST /v1/sessions
Idempotency-Key: <opaque-key>
Content-Type: application/json
```

```json
{
  "workspaceId": "ws_01J8XYZ",
  "extensions": [
    {
      "id": "official/pdf",
      "version": "1.4.2",
      "configuration": {
        "outputFormat": "pdf"
      }
    }
  ],
  "execution": {
    "backend": "nsjail",
    "resourceProfile": "standard"
  },
  "agentIsolation": {
    "processScope": "shared",
    "outerIsolation": "none"
  }
}
```

응답:

```json
{
  "sessionId": "sess_01J8ABC",
  "runtimeRevision": "rev_00001",
  "runtimeRevisionDigest": "sha256:...",
  "executionEnvironmentRevision": "env_standard_v1",
  "resolvedPolicy": {
    "agentIsolation": {
      "processScope": "shared",
      "outerIsolation": "none"
    },
    "executionBackend": "nsjail",
    "sandboxScope": "session",
    "networkMode": "none"
  }
}
```

### 36.5 Turn 생성

기존 `/messages`보다 durable operation identity가 명확한 `/turns`를 canonical API로 사용한다.

```http
POST /v1/sessions/{sessionId}/turns
Idempotency-Key: <opaque-key>
Content-Type: application/json
```

```json
{
  "messages": [
    {"role": "user", "content": "..."}
  ]
}
```

응답은 `turnId`를 즉시 반환하고 SSE/WebSocket stream을 연결할 수 있다.

Reference 구현 동작:

- `Content-Type` header는 정확히 하나이고 media type은 `application/json`이어야 하며, `charset` parameter가 있으면 `utf-8`이어야 한다. 아니면 `415 invalid_argument`(`UNSUPPORTED_MEDIA_TYPE`)다.
- `Idempotency-Key` header는 정확히 하나여야 한다. 없거나 둘 이상이면 `400 invalid_argument`(`INVALID_IDEMPOTENCY_KEY`)다. key는 1 byte 이상 256 bytes 이하이며, 이 길이를 벗어난 key는 `INVALID_REQUEST`로 거부된다.
- body는 유효한 UTF-8 JSON object `{"messages": [...]}` 하나이며 다른 member를 받지 않는다. 문자열의 `\u` escape가 짝이 맞지 않는 surrogate를 만들면 거부한다. 설정된 body 크기를 넘으면 `413 resource_exhausted`(`REQUEST_BODY_TOO_LARGE`)다.
- `messages`는 1개 이상 256개 이하다. 각 message는 `role`이 `user`이고 `content`가 비어 있지 않은 canonical text(§17.4.1)여야 한다. 서버는 text를 정규화하지 않는다. NFC가 아닌 입력(예: 자모로 분해된 한글)은 고쳐 쓰지 않고 거부하므로 client가 NFC로 정규화해서 보내야 한다. 모든 `content`의 byte 합은 배포가 정한 입력 한도(최대 1 MiB) 이하여야 한다.
- 위 body·message 규칙 위반은 `400 invalid_argument`(`INVALID_REQUEST`)이며 어느 규칙을 어겼는지는 응답에 싣지 않는다.
- 새 turn은 `202 Accepted`, 같은 key와 같은 request의 재전송은 `200 OK`로 응답한다. 응답 body는 다음과 같고 `status`는 `active` 또는 `queued`(§34.1)다. 재전송의 응답은 `deduplicated`가 `true`다.

```json
{
  "turnId": "turn_...",
  "status": "active",
  "deduplicated": false
}
```

### 36.6 Event stream

```http
GET /v1/sessions/{sessionId}/events
Last-Event-ID: 1842
```

event 이름은 §33.3과 같다. 표식 주석(`spec:event-names`) 사이의 목록은 구현의 event type과 같은지 검사하는 test의 입력이므로 표식을 유지한다.

<!-- spec:event-names:begin -->
```text
turn.accepted              durable
model.effect.prepared      durable
model.delta                ephemeral
model.settled              durable
tool.effect.prepared       durable
tool.stdout                ephemeral
tool.stderr                ephemeral
tool.lease.waiting         ephemeral
tool.externally_committed  durable
tool.settled               durable
turn.needs_confirmation    durable
turn.completed             durable
turn.failed                durable
turn.aborted               durable
```
<!-- spec:event-names:end -->

tool이 만든 artifact는 별도 event가 아니라 `tool.settled`의 settlement 결과가 참조한다.

SSE reconnect 시 `Last-Event-ID` 이후 durable event를 재전송하고 현재 turn snapshot을 함께 제공할 수 있다.

Reference 구현 동작:

- `Accept` header의 media range 목록에 `text/event-stream`이 0보다 큰 quality로 있어야 한다. 다른 range가 함께 있어도 되지만 wildcard(`*/*`, `text/*`)만으로는 event stream이 선택되지 않는다. 아니면 `406 invalid_argument`(`SSE_ACCEPT_REQUIRED`)다.
- `Last-Event-ID`는 생략하거나(처음부터 replay) 앞에 0을 붙이지 않은 10진 정수 하나여야 한다. 형식이 다르거나 현재 head보다 앞선 cursor는 `400 invalid_argument`(`INVALID_CURSOR`)다.
- 응답은 `retry: 1000` 다음에 `id`가 없는 `session.snapshot` event 하나를 보내고, 이어서 cursor 뒤의 durable event를 sequence 순서로 한 page까지 보낸다. durable event의 `id`는 event sequence, `event`는 위 목록의 이름이다.
- `session.snapshot`의 `data`는 `sessionId`, `activeTurnId`, `turnStatus`, `lastEventSequence`를 가진 JSON이다. active turn이 없으면 `activeTurnId`와 `turnStatus`는 `null`이다.
- durable event의 `data`는 `sequence`, `type`, `turnId`, `turnSequence`를 가진 JSON이며, event에 따라 `status`, `effectId`, `invocationId`, `service`, `operation`, `externalCommitId`, `resultRef`, `settlementKind`가 더 붙는다.
- handler는 한 page를 쓴 뒤 응답을 끝낸다. client는 마지막으로 받은 `id`를 `Last-Event-ID`로 다시 연결해 이어 받는다. 마지막 `id`가 `lastEventSequence`와 같으면 그 시점의 durable event를 모두 받은 것이다.
- ephemeral event(`model.delta`, `tool.stdout`, `tool.stderr`, `tool.lease.waiting`)는 현재 이 route로 전달되지 않는다.

### 36.7 Abort

```http
POST /v1/sessions/{sessionId}/turns/{turnId}/abort
Idempotency-Key: <opaque-key>
```

### 36.8 Runtime 변경

```http
PATCH /v1/sessions/{sessionId}/runtime
Idempotency-Key: <opaque-key>
```

이 API는 candidate Runtime Revision 생성과 staged activation을 수행한다.

### 36.9 Execution backend default 변경

Workspace default:

```http
PATCH /v1/workspaces/{workspaceId}/execution-default
```

Session override:

```http
PATCH /v1/sessions/{sessionId}/execution
```

실제 backend가 바뀌어도 Workspace DO의 authoritative file state를 migration하는 API로 취급하지 않는다.

### 36.10 Workspace file API

최소 지원:

```text
GET    /v1/workspaces/{id}/files/{path}
PUT    /v1/workspaces/{id}/files/{path}
DELETE /v1/workspaces/{id}/files/{path}
GET    /v1/workspaces/{id}/revisions
```

write는 expected revision/ETag 또는 idempotency key를 사용해야 한다.

### 36.11 Session close/delete

```text
POST   /v1/sessions/{id}/close
DELETE /v1/sessions/{id}
```

close는 active turn/effect를 controlled abort/settle한 뒤 Worker admission을 막는다. delete/retention semantics는 audit/compliance policy와 별도이며 §36.12를 따른다.

### 36.12 데이터 삭제와 export

삭제 semantics:

- session/workspace delete는 즉시 ACL revoke와 tombstone 기록을 수행하고, blob/object의 물리 삭제는 GC의 two-epoch 삭제(§16.4.3)를 거쳐 일어난다. grace 경과만으로 삭제하지 않는다.
- audit event는 사용자 데이터와 별도의 문서화된 retention 정책을 따른다. audit prefix는 그 prefix를 덮는 서명된 checkpoint가 있을 때에만 제거할 수 있으며 기간 경과만으로 삭제하지 않는다(§48.4).
- 기본 구성(tenant scope dedup)에서 blob 물리 삭제는 tenant 내 참조 mark 결과에만 의존한다.

Export:

- tenant-admin은 workspace archive(현재 revision snapshot)와 conversation export(JSON)를 요청할 수 있다. export 구현은 Phase 2 범위다.

### 36.13 오류 모델과 idempotency

오류 응답은 HTTP status와 함께 다음 JSON 본문을 반환하고, 같은 request ID를 `X-Request-ID` header에도 싣는다. `message`는 사람이 읽는 고정 문구이며 다른 subject의 결과, 내부 경로, key, signature를 포함하지 않는다.

```json
{
  "apiVersion": "v1alpha",
  "code": "idempotency_conflict",
  "reason": "IDEMPOTENCY_CONFLICT",
  "message": "the idempotency key was already used for a different request",
  "retryable": false,
  "requestId": "req_..."
}
```

`code`는 다음 18개 값 중 하나이며 proto `ErrorCode`와 1:1로 대응한다. `reason`은 code 안의 세부 원인을 나타내는 안정적인 대문자 식별자다.

| `code` | HTTP status | 대표 `reason` |
|---|---|---|
| `invalid_argument` | 400. method 오류는 405, `Accept` 불일치는 406, media type 오류는 415 | `INVALID_REQUEST`, `INVALID_IDEMPOTENCY_KEY`, `INVALID_CURSOR`, `METHOD_NOT_ALLOWED`, `SSE_ACCEPT_REQUIRED`, `UNSUPPORTED_MEDIA_TYPE` |
| `unauthenticated` | 401 | `AUTHENTICATION_REQUIRED` |
| `permission_denied` | 403 | `ACCESS_DENIED` |
| `not_found` | 404 | `RESOURCE_NOT_FOUND`, `ROUTE_NOT_FOUND` |
| `already_exists` | 409 | |
| `conflict` | 409 | `DURABLE_SEQUENCE_CONFLICT` |
| `failed_precondition` | 412 | `INVALID_TURN_TRANSITION` |
| `resource_exhausted` | 413(요청 크기), 429(quota·rate) | `REQUEST_BODY_TOO_LARGE` |
| `aborted` | 408 | `REQUEST_CANCELED` |
| `deadline_exceeded` | 504 | `REQUEST_DEADLINE_EXCEEDED` |
| `unavailable` | 503 | `STREAMING_UNAVAILABLE` |
| `internal` | 500 | `INTERNAL_ERROR`, `REQUEST_ID_GENERATION_FAILED` |
| `data_loss` | 500 | |
| `unsupported_protocol` | 400 | |
| `stale_generation` | 409 | `STALE_AUTHORIZATION_GENERATION` |
| `digest_mismatch` | 409 | |
| `idempotency_conflict` | 409 | `IDEMPOTENCY_CONFLICT` |
| `needs_confirmation` | 409 | |

`retryable: true`는 같은 요청을 같은 Idempotency-Key로 다시 보내도 안전함을 뜻한다.

Idempotency([ADR-010]):

- key scope는 tenant, 인증된 subject, HTTP method, canonical route template, target resource ID(있으면), Idempotency-Key의 keyed digest다.
- request digest는 정규화된 실효 body, mutation에 관계된 query/header 값, path parameter를 덮는다.
- 같은 key와 같은 digest는 같은 operation/resource를 반환한다. 같은 key와 다른 digest는 `409 idempotency_conflict`(`IDEMPOTENCY_CONFLICT`)이며 다른 subject의 결과를 노출하지 않는다.
- 인증과 권한 검사는 idempotency 조회보다 먼저 수행한다. public API idempotency와 외부 invocation ledger(§35.4)는 별개다.

## 37. 내부 서비스 구성

간단한 설치를 위해 논리 구성요소를 과도하게 microservice로 분리하지 않는다. 초기 배포는 4개의 host daemon/binary와 2개의 trusted Worker application을 중심으로 구성한다.

### 37.1 `platformd` — Go

하나의 unprivileged 프로세스에 다음 모듈을 포함한다.

- API Gateway
- Authentication
- Tenant/ACL Service
- Session Scheduler
- Extension Registry
- Capability/Authority Broker
- Model Gateway
- MCP Gateway
- Artifact Service
- Secret Service
- Policy Engine
- quota/GC coordinator

`platformd`는 Docker socket, `/dev/kvm`, host mount/network namespace 조작 capability를 가져서는 안 된다.

production command `platformd`는 public API 또는 state-backed consumer를 admission하기
전에 state, authentication, audit, object store, model, MCP, secret, scheduler, TLS를 포함한
전체 production graph를 구성하고 검증해야 한다. 일부 gate만 성공한 graph는 성공으로
승격하지 않고 즉시 역순 폐기한다. 모든 gate를 통과하기 전에는 public listener를
생성하지 않는다.

전체 구성에 실패해도 진단용 credentialed control UDS와 `control.protocol`은 유지할 수
있다. 이 예외는 public/application listener가 아니며 부분 graph를 publish할 권한을 주지
않는다. 이 상태에서 public API와 state consumer는 닫혀 있고 `state.celld`를 포함한 해당
capability는 `NOT_WIRED`여야 한다. 성공한 graph는 daemon lifetime에 귀속되고,
application listener, control listener, consumer를 먼저 정지한 뒤 dependency graph를
마지막에 닫는다.

development runtime은 별도 command `platformd-dev`로 구성한다. production command는
reference-memory/fake dependency나 runtime-profile 전환 flag를 받아서는 안 되고,
development command는 production config, release roots, secret-bearing credential file
입력을 받아서는 안 된다. 두 command는 control protocol과 종료 수명주기 plumbing을
공유할 수 있지만, 구성된 dependency graph나 runtime-profile 전환 경로는 공유하지
않는다.

### 37.2 `agentd` — Go

```text
agentd
├── workerd binary supervisor
├── workerd cgroup manager
├── shard admission/pressure manager
├── shard lifecycle/recycler
├── Runtime Bundle cache
└── SessionHost bootstrap/config
```

실제 Worker Loader 호출은 workerd 안의 trusted TypeScript `SessionHost`가 수행한다.

현재 `agentd` command는 위 operational graph를 아직 구성하지 않는
`diagnostic-only` credentialed control-UDS shell이다. workerd process, cgroup, shard 또는
application listener를 만들지 않고 `agent.workerd`와 `agent.isolation`을 `NOT_WIRED`로
보고한다. 시작 시 `--allow-platformd-uid` 또는 `--allow-platformctl-uid` 중 적어도 하나로
kernel UID와 logical peer role의 명시적 pair를 받아야 하며, 권한을 생략한 same-effective-UID
default는 없다. 이 shell의 `control.protocol`과 `daemon.agentd` 응답은 진단용
reachability이지 shard admission이나 production activation이 아니다.

### 37.3 `SessionHost` / `pi-runtime` — TypeScript

```text
SessionHost Worker
├── Dynamic Worker Loader binding
├── Runtime Revision verification adapter
├── stable broker bindings
└── Pi Worker lifecycle

Pi Dynamic Worker
├── AgentEngine adapter
├── Pi agent-core subset
├── extension runtime
└── lifecycle/tool dispatcher
```

### 37.4 `state-app` — TypeScript

celld에 배포되는 trusted Durable Object application이다.

```text
state-app
├── User DO
├── Session DO
├── Workspace DO
├── ExtensionState DO
├── CapabilityGeneration DO
└── Audit DO
```

### 37.5 `executord` — Go, privileged

```text
executord
├── NsJailProvider
├── DockerProvider
├── FirecrackerProvider
├── ExecutionEnvironment manager
├── sandbox scheduler/cache
├── UID/GID allocator
├── cgroup controller
├── network namespace/nftables manager
├── scratch/quota manager
├── sandboxd handshake broker
└── orphan reconciler
```

이 프로세스만 다음 privilege를 가질 수 있다.

- Docker socket, Docker backend가 enabled인 경우
- `/dev/kvm`, Firecracker backend가 enabled인 경우
- namespace/mount/network/cgroup operation에 필요한 Linux capability

가능하면 full root daemon 하나 대신 systemd sandboxing과 최소 capability set을 사용한다.

현재 `executord` command도 위 privileged provider graph를 구성하지 않는
`diagnostic-only` credentialed control-UDS shell이다. NsJail/Docker/Firecracker provider와
sandbox launcher를 만들지 않고, Docker socket이나 `/dev/kvm` handle을 열거나
cgroup/network/mount operation을 호출하지 않으며 모든 execution capability를 `NOT_WIRED`로
보고한다. `agentd`와 동일하게 명시적인
platformd/platformctl UID-to-role pair가 하나 이상 있어야 bind하며,
`control.protocol`과 `daemon.executord`가 `AVAILABLE`이어도 workload admission,
isolation conformance 또는 production activation을 뜻하지 않는다.

### 37.6 `sandboxd` — Go

NsJail jail, Docker container, Firecracker guest 안에서 동일한 작은 binary를 사용한다.

`sandboxd`는 다음을 가져서는 안 된다.

- Docker socket
- Firecracker API socket
- host `/dev/kvm`
- object store admin credential
- celld admin credential
- 다른 sandbox control socket

현재 Linux command는 listener를 열기 전에 다음 launch 입력을 모두 요구한다.

- canonical private `--control-socket`과 sealed `--command-manifest`의 effective value
  (둘은 설치 layout 기본값을 사용할 수 있음)
- non-root canonical `--command-manifest-owner-uid`
- canonical `--sandbox-id`와 positive `--generation`
- `--backend=nsjail|docker|firecracker|unkernel|gvisor|kata`
- canonical `--execution-environment-digest=sha256:<64-lowercase-hex>`
- `--protocol-version=1`과 하나 이상의 `--allow-client-uid`
- FD 3의 one-use 32-byte named-pipe launch nonce

선택 입력으로 canonical absolute `--process-cgroup-root`를 받는다. 이 값은 sandboxd에 위임된
cgroup v2 directory다. 주어지면 sandboxd는 tool process마다 그 아래에 child cgroup을 만들어
kill과 cancel의 범위로 쓴다(`cgroup.kill`, Linux 5.14 이상). 주어진 root를 쓸 수 없으면
그 root 없이 실행하지 않고 시작에 실패한다.

backend와 execution-environment digest는 `ServerConfig`의 launch authority로 고정된다.
`Spawn`의 `SandboxHandle`이 sandbox ID, generation, backend 또는 environment digest 중
하나라도 다르면 runner 호출 전에 거부하며, 이후 process operation은 그 검증된 Spawn으로
만든 server-local process binding 안에서만 resolve된다. process RPC metadata deadline은
최대 5분이고 deadline 없는 client 요청의 기본값은 30초다. server는 whole-request read를
5초로 제한하고 write horizon은 최대 metadata deadline 뒤 slow-reader 응답 여유 5초를 둔
5분 5초로 제한한다. 이 추가 5초는 authority나 operation deadline을 연장하지 않는다.

### 37.7 `platformctl` — Go

설치, init, doctor, status, backup/restore orchestration을 담당하는 단일 CLI다.

### 37.8 언어 선택

| 구성요소 | 언어 | 이유 |
|---|---|---|
| platformd | Go | 정적 배포, HTTP/SSE, concurrency, offline 운영 |
| agentd | Go | process/cgroup supervision |
| executord | Go | Docker/Firecracker/Linux namespace 연동 |
| sandboxd | Go | 작은 static-ish guest/container agent, signal/process 관리 |
| platformctl | Go | 단일 binary air-gap installer/CLI |
| SessionHost | TypeScript | stock workerd Worker Loader/RPC API 직접 사용 |
| Pi runtime | TypeScript | Pi package 및 extension ecosystem과 동일 언어 |
| state-app | TypeScript | celld Workers/Durable Object runtime |
| extension SDK/manifest compiler | TypeScript | extension authoring 및 JS module graph 처리 |

새로운 세 번째 host language를 추가하려면 운영/빌드 복잡도 증가를 정당화해야 한다.

### 37.9 내부 protocol

초기 단일 노드:

```text
platformd ↔ agentd
platformd ↔ executord
platformctl ↔ daemons
    = versioned Protobuf/Connect-style RPC over Unix domain socket
```

요구사항:

- peer UID/process permission
- UDS filesystem permission
- protocol version handshake
- request size limit
- structured error code
- deadline/cancellation

현재 Linux `controlrpc`는 socket path를 canonical absolute Linux UDS path로 제한하고,
symlink parent와 group/other-writable parent를 거부한다. socket parent는 server UID 소유여야
한다. 기본 socket mode는 정확히 `0600`이다. daemon에 control group GID(`--socket-group`)를
지정하면 server는 owner-only 상태에서 그 group으로 바꾼 뒤 그 group에만 `0660`으로 열며,
other 접근은 어떤 경우에도 허용하지 않는다. 파일 권한은 socket에 도달할 수 있는 주체만
정하고, admission은 `SO_PEERCRED` UID-role authority가 결정하므로 allowlist에 없는 group
member는 거부된다. client는 path의 device/inode/owner/group/mode를 dial 전후에 다시 확인하고,
예상한 group이 설정된 경우에만 `0660`을 받으며, 설정 시 socket owner를 예상 server UID로
고정한다. 예상 server UID를 설정하지 않으면 socket owner가 client 자신의 UID이거나 root일 때만
받는다. 다른 UID로 도는 daemon은 예상 server UID를 명시해야 하며, 그렇지 않으면 그 socket을
거부한다. kernel `SO_PEERCRED` UID가 socket owner와 같은지도 검증한다. client는 socket parent의
모든 상위 디렉터리도 확인한다. 각 상위 디렉터리는 root, socket owner, client UID 중 하나의
소유여야 하고, sticky bit 없이 group/other 쓰기가 가능하면 거부한다. daemon별 UID를 쓰려면
socket parent를 daemon별 디렉터리(각 daemon 소유, group/other 쓰기 금지)로 두고, 그 디렉터리들을
담는 상위 디렉터리는 root 소유로 둔다. agentd/executord shell의 server
authority는 `(UID, ProtocolPeer)` pair로 표현한다. 기존 independent allowlist compatibility
경로도 남아 있지만 multi-UID/multi-role Cartesian product가 생기는 구성은 거부한다. 두
shell은 `PLATFORMD`와 `PLATFORMCTL` 권한을 각각 명시적으로 설정하고, 한 UID에 두 role을
주는 설정은 development 편의일 뿐 service isolation 증거가 아니다. 커널의 "no ID" 값
`4294967295`와, user namespace에 mapping이 없는 모든 peer가 `SO_PEERCRED`에서 보이는 overflow
UID `65534`는 한 주체를 가리키지 않으므로 어떤 control server도 authority UID로 받지 않는다.

handshake는 protocol 1.0, descriptor digest, 최대 1 MiB message/frame, client role과 nonce를
검증하고, 응답의 configured server role을 nonce transcript에 결속한다. client는 endpoint별
expected server role을 확인하며 발급된 짧은 session은 kernel UID와 client role에 결속된다.
role-bound nonce digest 자체는 공개 transcript hash이므로 endpoint authentication은 pinned
UDS identity/ownership와 `SO_PEERCRED`에 의존한다. 이는 같은 UID의 악성 process에 대한
executable attestation이 아니다.

capability RPC는 request digest와 metadata deadline을 검증하고 caller cancellation을
provider까지 전파한다. caller가 deadline을 주지 않으면 client 기본값은 30초이며 server는
현재 시각보다 5분을 초과하는 metadata deadline을 거부한다. request/header read timeout은
5초이고 transport write horizon은 최대 metadata deadline에 slow-reader 응답 여유 5초를
더한 5분 5초다. 이 여유는 provider context나 request authority를 연장하지 않는다.
1 MiB message bound와 bounded header를 함께 적용하며 timeout, cancellation,
protocol/authority 오류는 structured RPC status로 fail-closed 처리한다. `platformctl doctor`의
세 daemon query는 이 per-request 상한과 별개로 더 짧은 30초 shared total budget을 사용한다.

다중 노드에서는 동일 logical protocol을 mTLS HTTP/2 transport로 확장할 수 있다.

### 37.10 인증 모델

v0.3 reference 인증은 오프라인에서 완결되어야 한다.

- **Local account store.** 비밀번호는 Unicode 15.0.0 NFC로 정규화한 값(RFC 8265 OpaqueString과 같은 규칙)을 memory-hard hash(예: argon2id)로 저장하고 검증하며 bootstrap admin은 `platformctl create-admin`으로 생성한다. 이 command는 아직 구현되지 않은 목표 상태다(§43 참조).
- **세션과 토큰.** Web UI는 http-only cookie 세션을, API는 scope가 제한된 personal access token(PAT)을 사용한다. PAT는 해시로 저장하고 만료/revoke를 지원한다.
- **선택 연동.** LAN 내 OIDC provider와 LDAP/AD 연동은 tenant/role mapping 규칙과 함께 Phase 2 범위로 설계한다. 인터넷 IdP 의존은 비목표다.
- **MFA.** 오프라인 친화적인 TOTP를 MAY 제공한다.
- 로그인 성공/실패, lockout, PAT 발급/사용은 §48 audit event에 포함한다.
- PAT의 성공한 사용은 다음 세 경우에 `LastUsedAt`, `UseCount`, `used` audit row로 durable하게 기록한다: 첫 사용, 마지막으로 기록된 사용 뒤 사용 audit 간격(기본 5분, 최대 24시간)이 지난 사용, 그리고 그 service가 같은 scope의 사용을 간격 안에 기록한 적이 없는 사용. 그 밖의 사용은 현재 durable record로 검증만 하고 쓰지 않는다. 따라서 PAT가 쓰인 scope마다 각 사용 전 간격 안에 그 scope를 이름으로 가진 `used` row가 있고, 한 scope의 사용이 다른 scope의 이후 사용을 가리지 않는다. scope별 기록 여부는 process memory에만 두므로 재시작한 service나 다른 service는 같은 scope를 한 번 더 기록한다. `UseCount`는 기록된 사용의 수이고, 기록되지 않은 사용의 시각은 audit되지 않는다.
- 벽시계가 PAT의 발급 시각이나 마지막으로 기록된 사용 시각보다 뒤로 가도 그 PAT의 인증을 거부하지 않는다. 사용 시각은 그 두 시각보다 앞서지 않게 올려서 판정하므로 `LastUsedAt`은 뒤로 가지 않고, 만료와 revoke는 그대로 적용된다.
- PAT revoke는 caller version을 받지 않는다. store transaction 안에서 현재 record에 적용하고 동시 수정이면 재시도한다. record를 새로 만드는 연산은 reserve를 남겨야 하므로, 발급이 capacity로 거부되어도 기존 record의 사용, revoke, login은 계속 기록된다.
- 벽시계가 audit chain head의 commit 시각보다 뒤로 가도 발급, 사용 기록, revoke, login을 거부하지 않는다. store는 그 transaction의 현재 시각을 chain head의 commit 시각으로 올려서 row의 commit 시각이 줄어들지 않게 하고, 만료를 포함한 transition도 같은 high-water mark로 판정한다. revoke 시각은 그 PAT의 발급 시각과 마지막으로 기록된 사용 시각보다 앞서지 않는다. row의 event 시각은 호출자의 시계 값 그대로이며 row 사이의 순서를 보장하지 않는다. 따라서 시계가 역행한 동안에도 존재하는 username과 없는 username의 login 실패는 같은 결과를 낸다. revoke의 내부 재시도는 5 ms에서 시작해 두 배씩 늘어나는 backoff를 두고 최대 8회 시도한다.
- 계정이 없는 username에 대한 login 실패는 account object와 그 audit chain에 넣지 않고, tenant별 고정 크기 record(`auth-unknown-logins:<tenantId>`)에 기록한다. 이 record는 포화하는 total, 첫·마지막 시도 시각, 최근 64건의 ring만 가지므로 traffic에 따라 커지지 않고 실제 account login과 경합하지 않는다.
- credential·account audit chain의 보존과 checkpoint는 §48.4를 따른다.

## 38. 권장 Repository 구조

```text
pi-platform/
├── go.mod                         # 단일 root Go module (go.work 없음)
│
├── cmd/
│   ├── platformd/
│   ├── agentd/
│   ├── executord/
│   ├── sandboxd/
│   └── platformctl/
│
├── internal/
│   ├── auth/
│   ├── tenant/
│   ├── acl/
│   ├── policy/
│   ├── capability/
│   ├── scheduler/
│   ├── modelgateway/
│   ├── mcpgateway/
│   ├── artifact/
│   ├── secret/
│   ├── quota/
│   ├── gc/
│   ├── agent/
│   ├── executor/
│   ├── nsjail/
│   ├── docker/
│   ├── firecracker/
│   ├── workspace/
│   └── release/
│
├── api/
│   ├── proto/
│   ├── json-schema/
│   └── generated/
│
├── workers/
│   ├── session-host/
│   ├── pi-runtime/
│   └── state-app/
│
├── packages/
│   ├── pi-adapter/
│   ├── extension-sdk/
│   ├── manifest-compiler/
│   └── protocol-types/
│
├── environments/
│   ├── definitions/
│   │   ├── minimal/
│   │   ├── python/
│   │   ├── document-tools/
│   │   └── browser/
│   ├── nsjail/
│   ├── oci/
│   └── firecracker/
│
├── sandbox/
│   ├── seccomp/
│   ├── filesystem-policy/
│   ├── nsjail-config/
│   └── sandboxd-init/
│
├── firecracker/
│   ├── kernel-config/
│   ├── rootfs-builder/
│   └── guest-init/
│
├── conformance/
│   ├── pi-workerd/
│   ├── session-state/
│   ├── effect-recovery/
│   ├── workspace/
│   ├── nsjail/
│   ├── docker/
│   ├── firecracker/
│   ├── object-store/
│   └── security/
│
├── deploy/
│   ├── systemd/
│   ├── airgap/
│   └── config/
│
└── docs/
```

**현재 구현 상태:** 위 트리는 권장 목표 구조다. 현재 `circulusd` 저장소는 다음 점에서 다르며, 실제 경로는 저장소를 기준으로 한다.

- `cmd/`에는 위 다섯 command 외에 `platformd-dev`와 qualification/관측용 command(`celld-storage-issue`, `celld-storage-observe`, `native-owner-observe`, `native-storage-cas-observe`, `objectstore-qualify`)가 있다.
- `internal/`은 위 목록과 다른 package 단위로 나뉜다. NsJail provider는 `internal/executor/nsjail/`, conformance gate는 `internal/conformance/<component>/`에 있으며, `acl`, `policy`, `capability`, `scheduler`, `quota`, `gc`, `nsjail`, `docker`, `firecracker` top-level package는 없다.
- `api/`에는 `descriptors/`가 추가로 있다. `packages/`에는 `protocol-types`, `extension-manifest`만 있으며 `pi-adapter`, `extension-sdk`, `manifest-compiler`는 없다.
- 최상위 `environments/`, `sandbox/`, `firecracker/`, `conformance/`는 없다. `deploy/`에는 `airgap/`, `helm/`, `images/`, `native-celld/`가 있고 `systemd/`, `config/`는 없다.
- 위 트리에 없는 `harness/`(비프로덕션 테스트 하네스), `scripts/`, `testdata/`가 있다.

upstream `computerd` fork는 core repository의 필수 component로 두지 않는다. 실험이 필요하면 `experimental/computerd-provider/`와 같이 별도 provider로 격리한다.

## 39. 단일 노드 배포

```text
Linux Host
├── platformd
├── celld
├── object store
├── agentd
│   └── workerd shards
├── executord
│   ├── NsJailProvider
│   ├── DockerProvider
│   └── FirecrackerProvider
├── nsjail binary/rootfs store
├── Docker daemon              # Docker backend enabled일 때만
└── /dev/kvm                   # Firecracker backend enabled일 때만
```

단일 노드에서도 public listener는 `platformd`만 가진다.

```text
Public:
  platformd HTTPS

Private UDS/loopback:
  celld
  object store
  agentd control
  executord control
  Docker socket
  per-sandbox control UDS
```

Firecracker guest control은 host-local vsock을 사용한다.

### 39.1 Privilege separation

reference systemd units:

```text
pi-platform.service        user=pi-platform, no host sandbox privilege
pi-agentd.service          user=pi-agent, cgroup/process supervisor privilege only
pi-executord.service       dedicated privileged service, hardened systemd unit
celld.service              dedicated user
object-store.service       dedicated user
```

`executord`가 compromise되면 host compromise 가능성이 있으므로 API surface를 매우 작게 유지한다.

## 40. 다중 노드 배포

```text
Control / State Nodes
├── platformd
├── celld
└── object store

Agent Nodes
└── agentd / workerd shards

Compute Nodes
├── executord
├── NsJail
├── optional Docker
└── optional Firecracker/KVM
```

Scheduler는 node capability를 기준으로 배치한다.

```yaml
nodeCapabilities:
  agent:
    workerd: true

  execution:
    nsjail: true
    docker: true
    firecracker: true

  architectures:
    - x86_64

  environments:
    - env_standard_v1
    - env_document_v1

  resourceClasses:
    - standard
    - heavy
```

### 40.1 Agent placement

Session은 어느 compatible agent node에서도 복원 가능해야 한다.

placement change:

```text
old agent node
   │ lease/fencing
   X
Session DO placementGeneration++
   │
   ▼
new agent node
```

### 40.2 Compute placement

Workspace sandbox도 다른 compatible compute node에서 재구축 가능해야 한다.

조건:

- 동일 ExecutionEnvironmentRevision artifact 보유/가져오기 가능
- Workspace Blob Store 접근 가능
- backend capability 충족
- network policy 지원
- architecture 일치

sandbox local cache는 node-local optimization일 뿐이다.

### 40.3 Service authentication

다중 노드 internal RPC는 mTLS와 node identity를 사용한다. node identity만으로 tenant resource access를 허용하지 않고 request에 포함된 opaque service authority를 함께 검증한다.

### 40.4 시간 동기화

- correctness의 1차 방어는 wall-clock이 아니라 fencing generation이다(§34.2).
- 그럼에도 authority deadline, lease expiry, 서명 유효기간 평가는 시계에 의존한다. 다중 노드 배포는 내부 NTP(chrony 등)로 노드 간 skew를 bounded(수 초 이내)로 유지해야 한다.
- deadline 비교에는 설정 가능한 skew 허용치를 적용하고, 허용치를 넘는 노드는 doctor/heartbeat에서 degraded로 표시하며 신규 placement에서 제외할 수 있다.
- 단일 노드는 자체 시계로 self-consistent하지만 서명/인증서 검증을 위해 설치 시 시계 sanity check를 수행한다.

## 41. 설치 프로필

설치 profile은 어떤 backend binary/daemon/artifact를 설치할지 결정한다. 사용자 session의 실제 backend 선택 정책과 동일한 개념이 아니다.

### 41.1 `lightweight`

```text
Agent:
    workerd

Native execution:
    NsJail only
```

```bash
sudo ./install.sh --profile lightweight
```

적합:

- Docker daemon 없이 작은 footprint를 원하는 서버
- curated native tool
- `/dev/kvm` 없는 환경
- 짧은 command가 빈번한 환경

reference default backend: `nsjail`

### 41.2 `docker`

```text
Agent:
    workerd

Native execution:
    Docker only
```

```bash
sudo ./install.sh --profile docker
```

적합:

- OCI image/toolchain 호환성이 중요
- 기존 Docker 운영 환경
- `/dev/kvm` 없음

reference default backend: `docker`

### 41.3 `full`

```text
Agent:
    workerd

Native execution:
    NsJail + Docker + Firecracker
```

```bash
sudo ./install.sh --profile full
```

사용자가 세 backend를 모두 선택할 수 있는 권장 기능-complete profile이다.

reference default backend는 `docker`로 두되 관리자가 `nsjail`로 변경할 수 있다. backend가 자동 fallback되는 것은 아니다.

### 41.4 `firecracker`

```text
Agent:
    workerd

Native execution:
    Firecracker only
```

```bash
sudo ./install.sh --profile firecracker
```

control plane을 systemd service로 설치하여 Docker daemon 없이 동작해야 한다.

### 41.5 `development`

```bash
sudo ./install.sh --profile development
```

- single-node
- NsJail 또는 Docker 선택 가능
- debug log
- 낮은 resource limit
- production secret 사용 금지
- broad debug capability는 production profile에 승격 금지
- process-local reference subordinate ledger와 deterministic fake effect 사용 가능
- reference store 재구성 테스트는 process kill/durable restart 증거가 아니며 production capability/readiness로 승격 금지

위 `development`는 installer/backend 선택 profile이다. daemon runtime profile과 같은
개념이 아니며, 이 install profile을 선택했다고 reference state나 fake executor가
자동으로 활성화되지 않는다.

별도 `platformd-dev` command의 초기 runtime profile 이름은
`development-reference`이다. 이 profile은 literal loopback TCP에만 bind하고
`productionEligible=false`를 고정한다. 현재 구현은 `/v1/status`와 credentialed diagnostic
control UDS만 제공하는 `diagnostic-only` shell이며 Session admission, state store, executor,
model, MCP를 구성하지 않는다. 따라서 상태에는 `state.implementation=none`,
`state.durability=none`, `execution.provider=none`,
`isolationConformance=NOT_RUN`을 보고한다. 실제 process-local ledger나 deterministic fake가
나중에 연결되기 전에는 `reference-memory` 또는 `fake`를 주장해서는 안 된다.

development public address는 canonical literal `127.0.0.0/8` 또는 `[::1]`과 nonzero port만
허용한다. wildcard, hostname, IPv4-mapped IPv6, zone ID, noncanonical port는 bind 전에
거부하고, bind 후 실제 주소도 요청한 loopback endpoint와 정확히 일치하는지 다시
검증한다. `Forwarded`와 `X-Forwarded-*`는 이 판정에 사용하지 않는다.

## 42. Air-gap Bundle

배포 파일 하나에 설치와 선택한 profile 실행에 필요한 모든 artifact를 포함한다.

```text
pi-platform-airgap-v0.3.0-linux-x86_64.tar.zst
```

release는 architecture별 별도 bundle로 배포한다. v0.3 reference target은 x86_64이며 aarch64 bundle은 Phase 2 목표다. `ExecutionEnvironmentRevision.architecture` field는 이미 이를 수용한다.

구조:

```text
bundle/
├── install.sh
├── platformctl
├── release-manifest.json
├── checksums.txt
├── signatures/
├── sbom/
│
├── bin/
│   ├── platformd
│   ├── agentd
│   ├── executord
│   ├── sandboxd
│   ├── workerd
│   ├── celld
│   ├── nsjail
│   ├── firecracker
│   ├── jailer
│   └── object-store
│
├── environments/
│   ├── registry.json
│   ├── nsjail-rootfs/
│   ├── oci-images/
│   └── firecracker/
│       ├── kernels/
│       └── rootfs/
│
├── sandbox-policy/
│   ├── seccomp/
│   ├── nsjail/
│   └── filesystem/
│
├── extensions/
│   ├── registry.json
│   ├── assessments/
│   └── bundles/
│
├── workers/
│   ├── session-host/
│   ├── pi-runtime/
│   └── state-app/
│
├── templates/
│   ├── config.yaml
│   ├── systemd/
│   └── compose/
│
└── migrations/
```

### 42.1 Release manifest

release manifest는 bundle의 `release-manifest.json`이며 wire 형식은 `api/json-schema/v1alpha/release-manifest.schema.json`이다. 아래는 `candidate` release의 완전한 예시다. `<sha256>`은 lowercase hexadecimal 64자 digest, `<commit>`은 lowercase hexadecimal 40자 git commit, `<signature>`는 64-byte Ed25519 signature의 padded standard base64(88자)를 나타내는 자리표시자다. 표식 주석(`spec:release-manifest-example`) 사이의 블록은 자리표시자를 채운 뒤 release manifest 검증을 그대로 통과해야 하는 test 입력이므로 표식을 유지한다.

<!-- spec:release-manifest-example:begin -->
```json
{
  "schemaVersion": 1,
  "release": {"version": "0.3.0", "status": "candidate", "architectures": ["x86_64"]},
  "toolchains": {"go": "1.26.11", "node": "24.23.0", "pnpm": "10.34.9", "protoc": "3.21.12", "protocGenGo": "1.36.10", "protocGenConnectGo": "1.19.1"},
  "components": [
    {"name": "platformd", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/platformd", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "platformd.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "agentd", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/agentd", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "agentd.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "executord", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/executord", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "executord.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "sandboxd", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/sandboxd", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "sandboxd.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "workerd", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/workerd", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "workerd.gz", "sha256": "<sha256>", "extractionRecipe": "gzip-single-file-v1", "extractedExecutableSha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "celld", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/celld", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "celld.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "session-host", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/session-host", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "session-host.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "pi-runtime", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/pi-runtime", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "pi-runtime.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]},
    {"name": "state-app", "version": "0.3.0", "commit": "<commit>", "license": "Apache-2.0", "source": "https://source.example.invalid/state-app", "qualification": "conformance-pass", "artifacts": [{"architecture": "x86_64", "name": "state-app.tar.zst", "sha256": "<sha256>", "sizeBytes": 1048576, "signature": {"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}}]}
  ],
  "protocolCompatibility": [
    {"pair": "platformd-agentd", "minimum": {"major": 1, "minor": 0}, "maximum": {"major": 1, "minor": 0}, "descriptorSha256": "<sha256>"},
    {"pair": "platformd-executord", "minimum": {"major": 1, "minor": 0}, "maximum": {"major": 1, "minor": 0}, "descriptorSha256": "<sha256>"},
    {"pair": "session-host-dynamic-worker", "minimum": {"major": 1, "minor": 0}, "maximum": {"major": 1, "minor": 0}, "descriptorSha256": "<sha256>"},
    {"pair": "executord-sandboxd", "minimum": {"major": 1, "minor": 0}, "maximum": {"major": 1, "minor": 0}, "descriptorSha256": "<sha256>"},
    {"pair": "state-app-schema", "minimum": {"major": 1, "minor": 0}, "maximum": {"major": 1, "minor": 0}, "descriptorSha256": "<sha256>"}
  ],
  "signatures": [{"algorithm": "ed25519", "keyId": "release-root-1", "value": "<signature>"}]
}
```
<!-- spec:release-manifest-example:end -->

규칙:

- `release.status`는 `development`, `candidate`, `production` 중 하나다. `release.architectures`는 `x86_64`, `aarch64` 중 중복 없는 1개 이상이다.
- component 이름은 `^[a-z][a-z0-9-]{0,63}$`이고 manifest 안에서 고유하다. 각 component는 `name`, `version`, `commit`, `license`, HTTPS `source`, `qualification`, `artifacts`를 가진다.
- `candidate`와 `production` release는 다음 9개 component를 모두 포함해야 한다: `platformd`, `agentd`, `executord`, `sandboxd`, `workerd`, `celld`, `session-host`, `pi-runtime`, `state-app`. `nsjail`, `firecracker`, `jailer`, object store처럼 그 밖의 component는 같은 형식으로 추가한다.
- `candidate`와 `production` release는 §50.3의 다섯 protocol pair를 모두 `protocolCompatibility`에 가지며, manifest signature가 1개 이상이고 `unresolvedArtifacts`가 비어 있어야 한다. 모든 component는 release의 각 architecture(또는 `any`)에 대한 artifact를 가지며, 모든 artifact는 양수 `sizeBytes`와 `signature`를 가진다. `toolchains`는 `protocGenGo`와 `protocGenConnectGo`도 pin한다.
- `workerd` artifact는 `extractionRecipe: gzip-single-file-v1`과 `extractedExecutableSha256`을 함께 가진다(§45).
- `development` release는 위 필수 component, signature, protocol pair 요구를 받지 않으며 `unresolvedArtifacts`에 아직 없는 artifact를 적을 수 있다. release signature 검증은 `candidate`와 `production` 상태만 받으므로 `development` manifest는 production startup의 근거가 될 수 없다.
- 이 검증은 형식과 promotion 완전성만 확인한다. signature bytes의 신뢰는 offline release trust root로 따로 검증한다.

모든 rootfs/image/seccomp bundle도 digest와 signature를 갖는다.

설치 이후 인터넷 접근은 필요하지 않아야 한다.

## 43. 설치 절차

**현재 구현 상태:** 이 절은 목표 상태다. 현재 저장소에는 release bundle의 `install.sh`가 없다. `cmd/platformctl`은 `platformctl doctor`와 `platformctl capabilities`만 구현하며, 그 밖의 subcommand는 usage 오류(종료 코드 2)로 거부한다. §43.3의 `init`, `up`, `create-admin`과 §43.4의 `status`는 아직 구현되지 않은 목표 command다. §53.18 install/upgrade 항목은 conformance gate(`install.profile`)가 provisioned host에서 외부 `PASS`를 얻기 전까지 `NOT_RUN`으로 남는다. provisioned host가 없으면 이 gate는 `UNAVAILABLE`을 반환한다.

### 43.1 기본 설치

```bash
tar -xf pi-platform-airgap-v0.3.0-linux-x86_64.tar.zst
cd pi-platform-airgap-v0.3.0-linux-x86_64
sudo ./install.sh --profile full
```

### 43.2 설치 작업

```text
1. release manifest, checksum, signature 검증
2. CPU architecture 확인
3. kernel/cgroup v2/namespaces 확인
4. unprivileged user namespace 및 required helper 상태 확인
5. nftables/network namespace 기능 확인
6. profile에 따라 NsJail binary/config 설치
7. profile에 따라 Docker 확인/설치 artifact 적용
8. profile에 따라 /dev/kvm 확인
9. Firecracker/jailer 설치
10. system user/group 생성
11. executord privilege/systemd hardening 적용
12. data/environment directory 생성
13. local CA와 service credential 생성
14. object store 초기화
15. bucket 생성
16. object-store CAS conformance
17. celld state app 배포
18. workerd SessionHost bundle/config 생성
19. NsJail rootfs import + digest 검증
20. OCI image import
21. Firecracker kernel/rootfs 등록
22. extension/runtime registry import
23. bootstrap admin 생성
24. platformctl doctor 실행
```

필요하지 않은 backend의 privileged component는 설치/enable하지 않는 것을 권장한다.

예: `lightweight` profile에서 Docker daemon과 `/dev/kvm` 관련 unit이 필요하지 않다.

### 43.3 초기 설정

```bash
sudo platformctl init           # 목표 상태: 미구현
sudo platformctl up             # 목표 상태: 미구현
sudo platformctl doctor
sudo platformctl create-admin   # 목표 상태: 미구현
```

### 43.4 상태 확인

```bash
platformctl status              # 목표 상태: 미구현
platformctl capabilities
platformctl doctor
```

### 43.5 Install fail-closed

다음 critical test 실패 시 관련 backend/state plane을 available로 표시하지 않는다.

- object-store CAS
- celld fencing
- workerd dynamic worker isolation
- NsJail namespace/seccomp/resource enforcement
- Docker hardening, Docker profile인 경우
- Firecracker jailer/KVM/vsock, Firecracker profile인 경우

`full` profile에서 일부 optional backend가 실패하면 설치 자체를 중단할지 해당 backend만 unavailable로 둘지는 `strictInstall` 정책으로 정하되, 실패한 backend를 usable로 표시해서는 안 된다.

## 44. `platformctl doctor`

`doctor`는 단순 process status가 아니라 실제 end-to-end security/correctness test를 실행한다.

### 44.1 Host

```text
- architecture
- kernel baseline: Linux 5.15 이상(cgroup v2 unified hierarchy 필수), 권장 6.1 이상
- cgroup v2
- user/mount/pid/net/ipc/uts namespace
- 배포판 unprivileged userns 제한(AppArmor 등) 감지와 보고. executord가 privileged launcher이므로 unprivileged userns 자체는 동작 전제조건이 아니다
- free disk/inodes
- project quota or scratch quota support
- nftables
- /dev/kvm
```

### 44.2 Object Store

```text
- bucket access
- conditional write
- ETag CAS
- concurrent CAS single winner
- read-after-write
- restart persistence
```

### 44.3 celld/state app

```text
- object creation
- SQLite transaction
- ownership fencing
- Session DO turn transaction
- recovery
- commit durability: commit 직후 kill -9 후 재시작 시 commit 내용 관찰(§15.8)
- 설정된 celld→object store 복제 RPO 검증
```

### 44.4 workerd / Pi

```text
- Dynamic Worker load
- required compatibilityDate/flags
- stable broker binding
- globalOutbound=null
- fetch/WebSocket/raw socket outbound rejection
- isolate global state separation
- content-addressed worker revision replacement
- low-level Pi AgentEngine initialization
- mock model turn
- two extension hook order
- two-session global isolation
- shard cgroup pressure/recycle smoke test
```

### 44.5 Durable effect recovery

fault injection으로 각 commit boundary 사이를 중단한다.

```text
turn accepted
model prepared
model dispatched
model start claimed
model settled
tool prepared
tool dispatched
tool start claimed
workspace externally committed
tool settled
turn completed
```

boundary 목록은 §53.5와 같다.

재시작 후 다음을 확인한다.

- duplicate workspace mutation 없음
- unsafe tool 자동 replay 없음
- stale generation 거부
- externally committed effect는 settlement만 재개

### 44.6 NsJail

```text
- namespace 생성
- unique host UID/GID mapping
- no_new_privs
- capability drop
- read-only rootfs
- /workspace 외 host path 비가시성
- cgroup CPU/memory/PID limit
- seccomp policy violation kill/deny
- network default deny
- UDS sandboxd handshake
- process group cancellation
- workspace round trip
- destroy cleanup
```

### 44.7 Docker

```text
- sandbox creation
- non-root process
- read-only rootfs
- cap-drop/no-new-privileges
- workspace round trip
- CPU/memory/PID limits
- network deny
- Docker socket invisibility
- sandboxd UDS
```

### 44.8 Firecracker

```text
- KVM access
- jailer
- unique UID/GID
- VM boot
- vsock sandboxd handshake
- workspace round trip
- command execution
- resource limit
- no-NIC default deny
- scratch cleanup
```

### 44.9 Backend availability output

```text
NsJail       available
Docker       available
Firecracker  unavailable: /dev/kvm not found
```

UI/API는 이 결과와 server policy를 결합해 실제 선택 가능한 backend만 노출한다.

### 44.10 Daemon UDS와 machine-readable report 경계

현재 `platformctl doctor`는 하나의 `uds.protocol` probe에서 서로 다른 canonical UDS
세 개를 정확히 다음 role로 확인한다.

```text
platformd.sock  -> PLATFORMD
agentd.sock     -> AGENTD
executord.sock  -> EXECUTORD
```

각 query는 caller `PLATFORMCTL`, endpoint의 expected server role, protocol version과
descriptor digest, request identity/sequence, capability semantics를 검증한다. agentd와
executord에는 각각 `daemon.agentd`, `daemon.executord` capability가 필요하다. 세 query는
개별 timeout이 아니라 하나의 shared total deadline을 사용하며 `--uds-timeout`은 30초를
초과할 수 없다. 단, 이는 process wall-clock hard bound가 아니다. 현재 `NewClient`의
canonical-path, symlink, `Lstat`/identity 검사는 context를 받지 않는 synchronous filesystem
lookup이다. custom FUSE/NFS-backed path가 metadata lookup에서 멈추면 shared deadline을
초과할 수 있다. 기본 local `/run` layout은 local metadata가 bounded하게 응답한다는 운영
가정이며, hard bound가 필요하면 context-aware descriptor-relative lookup 또는 별도 process
isolation이 추가되어야 한다. authority/protocol/semantic contradiction은 `FAIL`, endpoint
reachability나 shared deadline 소진은 `UNAVAILABLE`, 개별 probe가 관찰한 caller
cancellation은 `NOT_RUN`이다. 한 endpoint가 실패해도 나머지 endpoint를 계속 확인하고,
실패한 endpoint를 모두 reason에 적는다. 그중 하나라도 `FAIL`이면 결과는 `FAIL`이다. shared
deadline이 소진되면 남은 endpoint는 query하지 않고 deadline 소진으로 적는다. 다만 enclosing doctor run이 최종 완료 경계까지 cancellation을
관찰하면 부분 report 전체를 버리고 context error를 반환한다. 어느 non-`PASS` 결과도 profile
qualification을 만족시키지 않는다.

doctor JSON은 `schemaVersion=1`, `apiVersion=v1alpha`, probe run ID, profile,
configuration/release digest, host ID, `platformctl` runner binary digest, boot-target instance
ID, production-profile bit, 정렬된 exact required-component set, 시작/종료/관찰 시각과 각
result/evidence class/artifact digest를 포함한다. result는 component 순서, 각
`artifactReferences`는 artifact name 순서로 canonical sort하며 duplicate나 noncanonical
순서를 의미 검증에서 거부한다. 생성 시 reason/evidence 형식, required result 누락,
production evidence class, `profileQualified`, `productionEligible`, `failureReason`의 의미를
결과에서 다시 계산하여 검증한다. `productionEligible`은 qualified production profile에서
required/optional을 가리지 않고 모든 `PASS`가 external 또는 (`host.*`의) host-observation
evidence일 때만 true다. optional component의 reference-only `PASS`는 report를 버리지 않고
`productionEligible`만 false로 만든다.

`api/json-schema/v1alpha/doctor-report.schema.json`은 wire document의 구조와 bounded field
형식만 검증한다. schema validation만으로 current identity, canonical ordering, freshness,
required-component 충족이나 qualification 의미가 증명되지 않는다. 저장된 report를
재사용하려는 caller는 추가로 `internal/doctor.ValidateCurrent`를 호출해 현재 identity와
결과 의미를 다시 검증해야 한다. freshness age는 `ObservedAt`이 아니라 probe 전체를 포함한
`StartedAt`부터 계산한다. caller maximum age는 positive이고 24시간 이하여야 하며,
`FinishedAt` 또는 `ObservedAt`이 현재보다 미래이거나 `FinishedAt-StartedAt` evidence window가
24시간을 넘으면 거부한다. `ObservedAt`도 `[StartedAt, FinishedAt]` 범위 안이어야 한다.

이 report와 UDS probe의 한계는 명시적이다. `runnerBinaryDigest`는 report를 만든
`platformctl` binary의 identity이고, UDS artifact digest는 공통 protocol descriptor
identity다. handshake role은 그 socket에 구성된 logical server role을 증명할 뿐 daemon
executable/build digest, process instance 또는 complete dependency graph를 attest하지 않는다.
retained JSON은 서명되지 않고 pinned trusted storage에서 읽히지 않으며 현재 production
startup은 이를 소비하지 않는다. 따라서 descriptor/role `PASS`나 report 자체를 public
listener, daemon admission 또는 production startup authority로 사용해서는 안 된다.

기본 `/run/pi-platform/platformd.sock`, `agentd.sock`, `executord.sock`은 현재 local
single-node runtime layout의 가정일 뿐 service discovery나 component identity가 아니다.
`--platformd-socket`, `--agentd-socket`, `--executord-socket` override는 그 doctor invocation의
진단 target만 바꾸며 daemon startup configuration을 바꾸지 않는다. 선택한 socket path는
retained report의 component identity에 포함되지도 않는다. production graph가 없는
`platformd-dev`, 초기 `agentd`/`executord` diagnostic shell 또는 custom UDS가 handshake에
응답했다는 사실을 startup authority로 승격해서는 안 된다.

daemon이 `platformctl`과 다른 UID로 실행되는 구성에서는 `--platformd-uid`, `--agentd-uid`,
`--executord-uid`로 각 control socket을 소유하고 serve해야 하는 UID를, `--control-socket-group`으로
그 socket들이 공유될 수 있는 GID를 준다(§37.9). UID를 주지 않은 endpoint는 관측된 socket
owner를 그대로 신뢰하고, group을 주지 않으면 owner-only(`0600`) socket만 받는다.
`platformctl capabilities`는 한 endpoint에 대해 같은 의미의 `--server-role`, `--socket`,
`--server-uid`, `--socket-group`을 받는다. `--require NAME`을 반복하여 필요한 capability를
지정할 수 있다. 정상 응답이면 전체 JSON을 출력하고, 요구한 항목이 누락되거나
`available`이 아니면 해당 항목을 stderr에 표시하고 종료 코드 1을 반환한다.

## 45. 기본 설정 파일

경로:

```text
/etc/pi-platform/config.yaml
```

설정 parser는 기본값을 채우지 않는다. 모든 항목을 명시해야 하며, 생략한 항목은 zero value로 읽혀 대부분의 검증에서 거부된다. 알 수 없는 key, YAML alias/anchor/explicit tag, 둘 이상의 YAML 문서, 1 MiB를 넘는 문서는 거부한다. 아래 예시는 parser와 `full` 설치 profile 검증을 그대로 통과해야 하는 완전한 문서다. 표식 주석(`spec:config-example`) 사이의 블록은 parser 검증 test의 입력이므로 표식을 유지한다.

Production-shaped reference example:

<!-- spec:config-example:begin -->
```yaml
server:
  publicAddress: 0.0.0.0:8443
  dataDirectory: /var/lib/pi-platform

deployment:
  mode: single-node

strictInstall: true

state:
  provider: celld
  endpoint: http://127.0.0.1:8080
  readKeyId: state-read-current-1
  readRootKeyFile: /run/credentials/pi-platform/state-read.key
  dispatchStartKeyId: state-dispatch-current-1
  dispatchStartRootKeyFile: /run/credentials/pi-platform/state-dispatch-start.key
  admissionKeyId: state-admission-current-1
  admissionRootKeyFile: /run/credentials/pi-platform/state-admission.key
  brokerKeyId: state-broker-current-1
  brokerRootKeyFile: /run/credentials/pi-platform/state-broker.key
  httpTimeout: 5s
  dispatchStartTimeout: 30s
  instanceId: state-node-1
  transactionDomainId: state-domain-1
  minimumProbeEpoch: 1
  maximumEvidenceAge: 1h
  productionEvidenceFile: /etc/pi-platform/state/celld-evidence.json
  conformanceRootsFile: /etc/pi-platform/state/conformance-roots.json
  runtimeRootsFile: /etc/pi-platform/state/runtime-roots.json

objectStore:
  endpoint: http://127.0.0.1:8333
  stateBucket: pi-celld-state
  workspaceBlobBucket: pi-workspace-blobs
  artifactBucket: pi-artifacts

agent:
  runtime: workerd
  perSessionIsolate: true

  defaultIsolation:
    processScope: shared
    outerIsolation: none

  shard:
    cpu: 4
    maxResidentSessions: 200
    maximumLifetime: 6h
    memoryLimit: 4GiB
    memoryAdmissionHighWatermark: 80%
    recycleOnOom: true
    recycleOnHeapPressure: true

execution:
  allowUserSelection: true

  allowedBackends:
    - nsjail
    - docker
    - firecracker

  defaultBackend: docker
  sandboxScope: auto              # auto | session | invocation (§25)
  workspaceProjection: materialized-manifest

  fallback:
    mode: disabled

executors:
  nsjail:
    enabled: true
    binary: /usr/lib/pi-platform/nsjail
    environmentRoot: /var/lib/pi-platform/environments
    cgroupRoot: /sys/fs/cgroup/pi-platform
    uniqueUidPerSandbox: true
    allowPasta: false

  docker:
    enabled: true
    mode: system
    socket: unix:///var/run/docker.sock

  firecracker:
    enabled: true
    firecrackerBinary: /usr/lib/pi-platform/firecracker
    jailerBinary: /usr/lib/pi-platform/jailer
    kernelDirectory: /var/lib/pi-platform/firecracker/kernels
    rootfsDirectory: /var/lib/pi-platform/firecracker/rootfs

workspace:
  projectionMode: materialized-manifest
  manifestVerification: full-scan
  diffStrategy: auto              # auto | full-scan | overlayfs (§17.5)
  treeManifestThreshold: 50000
  leaseWaitPolicy: queue
  leaseAcquireTimeout: 120s
  blobHash: sha256

network:
  defaultMode: none
  productionPolicyAuthority: host

models:
  default: local/primary

  endpoints:
    local/primary:
      protocol: openai-compatible
      endpoint: http://127.0.0.1:8000/v1

security:
  turnAuthorityTtl: 5m            # 신규 broker call admission 상한(state app turn lease TTL 최대 5분, §34); effect 지속시간 상한 아님(§29.7)
  turnAuthorityRenewal: lease-bound
  maxTurnWallClock: 2h
  rotatePlacementGenerationOnShardFailure: true
  exposeRawSecretsToExtensions: false
  unreviewedExtensionMinimumOuterIsolation: firecracker

api:
  requireIdempotencyKeyForMutations: true
  durableEventRetention: 7d

retention:
  workspaceBlobGcGrace: 24h
  artifactDefault: 30d
  runtimeRollbackWindow: 24h

resourceProfiles:                 # §46.1
  light:
    cpu: 1
    memory: 1GiB
    swap: 0
    pids: 128
    scratchDisk: 2GiB
    commandTimeout: 60s
    openFiles: 256

  standard:
    cpu: 2
    memory: 2GiB
    swap: 0
    pids: 256
    scratchDisk: 8GiB
    commandTimeout: 300s
    openFiles: 1024

  heavy:
    cpu: 4
    memory: 8GiB
    swap: 0
    pids: 512
    scratchDisk: 32GiB
    commandTimeout: 1800s
    openFiles: 4096

agentShardProfiles:               # §46.2
  standard:
    cpu: 4
    memory: 4GiB
    maxResidentSessions: 200
    maxLifetime: 6h

policy:                           # §46.3
  users:
    defaultMaximumResourceProfile: standard

  extensions:
    official/libreoffice:
      minimumResourceProfile: standard
```
<!-- spec:config-example:end -->

parser가 하나의 값만 받는 항목. 이 값들은 선택지가 아니라 설정 schema가 강제하는 고정값이다.

| 항목 | 받는 값 |
|---|---|
| `deployment.mode` | `single-node`(`multi-node`는 미지원으로 거부) |
| `state.provider` | `celld` |
| `agent.runtime` | `workerd` |
| `agent.perSessionIsolate`, `agent.shard.recycleOnOom` | `true` |
| `execution.fallback.mode` | `disabled` |
| `execution.workspaceProjection`, `workspace.projectionMode` | `materialized-manifest` |
| `executors.nsjail.uniqueUidPerSandbox`(nsjail 활성 시) | `true` |
| `workspace.blobHash` | `sha256` |
| `network.defaultMode` | `none` |
| `network.productionPolicyAuthority` | `host` |
| `security.turnAuthorityRenewal` | `lease-bound` |
| `security.rotatePlacementGenerationOnShardFailure` | `true` |
| `security.exposeRawSecretsToExtensions` | `false` |
| `security.unreviewedExtensionMinimumOuterIsolation` | `firecracker` |
| `api.requireIdempotencyKeyForMutations` | `true` |

교차 검증:

- `agent.defaultIsolation.processScope`가 `shared` 또는 `tenant`이면 `agent.shard.cpu`는 양수이고 `agent.shard.recycleOnHeapPressure`는 `true`여야 한다.
- `execution.allowedBackends`는 중복 없이 1개 이상이며, `executors.<backend>.enabled`가 `true`인 backend 집합과 정확히 같아야 한다. `execution.defaultBackend`는 그 집합에 속한다.
- `security.turnAuthorityTtl`은 `security.maxTurnWallClock`보다 짧아야 한다. reference state app의 범위(§34)에 맞춰 `turnAuthorityTtl`은 1ms 이상 5m 이하, `maxTurnWallClock`은 24h 이하이며 두 값 모두 millisecond 단위로 나누어떨어져야 한다. 두 값은 state app에 자동으로 전달되지 않는다. state app은 `CIRCULUSD_STATE_ADMISSION_POLICY`의 `turnLeaseTTLms`와 `maxTurnWallClockMs`(생략 시 2시간)를 사용하므로 운영자가 같은 값을 넣는다.
- 모든 `resourceProfiles.<name>.commandTimeout`은 `security.maxTurnWallClock` 이하다. command는 turn 안에서 실행되므로 turn보다 오래 살 수 없다.
- `agent.defaultIsolation.outerIsolation`이 `nsjail`, `docker` 또는 `firecracker`이면 같은 이름의 `executors.<backend>.enabled`가 `true`여야 한다.
- 활성 executor의 binary와 directory 경로(`executors.nsjail.binary`, `environmentRoot`, `cgroupRoot`, `executors.firecracker.*`)는 `/`일 수 없다.
- `state`의 credential, evidence, trust-roots 파일은 `server.dataDirectory` 또는 그 하위에 둘 수 없다. data directory는 daemon이 쓰고 sandbox에 projection되는 tree를 담는다.
- `resourceProfiles`와 `agentShardProfiles`는 각각 1개 이상이다. `policy.users.defaultMaximumResourceProfile`은 정의된 resource profile을 가리킨다. `policy.extensions.<id>.minimumResourceProfile`은 정의된 profile이어야 하며 모든 항목이 기본 최대 profile 이하여야 한다.
- `models.default`는 `models.endpoints`의 key여야 한다.
- 설치 profile은 활성 backend 집합을 고정한다. `lightweight`는 nsjail만, `docker`는 docker만, `firecracker`는 firecracker만, `unkernel`은 unkernel만, `gvisor`는 gvisor만, `kata`는 kata만 활성이고 각자가 default backend다. `full`은 default backend가 `docker` 또는 `nsjail`이며, `strictInstall: true`이면 세 backend가 모두 활성이어야 한다. `development`는 nsjail, docker, unkernel, gvisor 중 하나 이상이 활성이고 firecracker와 kata는 비활성이다. 위 예시는 `full` profile이다.

이 schema에 없는 key는 거부된다. 본문에서 언급하지만 설정 schema에 아직 없는 key(예: `sessions.concurrentTurnPolicy`, §34.1)와 값(예: `execution.sandboxScope: workspace`, §25; `workspace.projectionMode: fuse-experimental`, §17.7)은 예약이다.

이 파일은 production-shaped 구성 예시이며 `platformd-dev`가 읽지 않는다.
development diagnostic shell은 `--listen`, `--socket`과 control socket의 peer를 정하는
`--allow-uid`, `--socket-group`만 받으며 production configuration, release manifest,
trust roots를 받지 않는다.

`state.endpoint`는 pin된 celld의 public Worker listener를 가리키는 명시적
port의 literal-loopback HTTP origin이어야 한다. Reference service는 celld를
`--listen 127.0.0.1:8080`으로 시작한다. celld의 internal/operator listener나
private route를 application protocol로 사용하지 않는다.

state app에 대한 application 요청 권한은 네 credential role로 나뉘며, role마다 서로
다른 key ID와 root-key 파일을 사용한다.

| Role | 설정 key | 서명하는 state-app ingress |
|---|---|---|
| read | `readKeyId`, `readRootKeyFile` | Session event와 blob 읽기 |
| dispatch start | `dispatchStartKeyId`, `dispatchStartRootKeyFile` | dispatch attempt의 start claim(§35.1.2) |
| admission | `admissionKeyId`, `admissionRootKeyFile` | turn admission과 admission planning(§33.2) |
| broker | `brokerKeyId`, `brokerRootKeyFile` | Session broker 연산(engine step, dispatch, settlement, 복구, turn 제어; §34.4) |

state app은 각 ingress에서 그 role에 구성된 key만 받으므로 한 role의 key로 서명한
요청은 다른 role의 ingress에서 거부된다. 서로 다른 role이 같은 key ID나 같은 key
material을 쓰는 구성은 state app과 platformd 양쪽에서 거부한다. role별 ingress path,
Worker binding, key rotation 절차는 `docs/reference/state-app-credentials.md`를 따른다.

key material을 YAML에 직접 넣지 않으며, 모든 credential/evidence/root 경로는
서로 다른 canonical absolute non-root 파일이어야 한다. credential 파일 내용은
공백이나 개행이 없는 canonical lowercase hex이고, decode 결과는 32..256
bytes여야 한다. Linux credential loader는 모든 경로 component를 pinned descriptor로
순회하며 symbolic/magic link를 거부한다. credential parent는 root 또는 platformd
effective UID 소유이고 group/other writable이 아니어야 한다(root-owned sticky
directory는 허용한다). 최종 credential은 platformd effective UID가 소유한
link-count 1의 regular file이며 mode는 정확히 `0400` 또는 `0600`이어야 한다. 네
credential은 key ID, path, device/inode, decoded key material이 모두 달라야 한다.

startup은 네 파일 descriptor를 함께 고정하고 `fstat` 전후의 identity, metadata,
size가 같은 bounded snapshot을 한 번만 읽는다. client가 key를 복사한 뒤 encoded와
decoded loader buffer를 지우며, 비-Linux build는 안전하지 않은 fallback 없이
fail-closed한다. request별 파일 재읽기는 key rotation protocol로 간주하지 않는다.

production evidence와 두 trust-roots 파일은 credential과 다른 public trust-anchor
정책을 사용한다. Linux loader는 `/`부터 각 component를 `openat2`의
`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`로 순회한다. 모든
parent는 root-owned directory이고 group/other writable이 아니어야 하며 sticky
world-writable 예외를 허용하지 않는다. 최종 proof 파일은 root-owned, link-count
1의 regular file이고 mode는 정확히 `0444` 또는 `0644`이다.

loader는 evidence, conformance roots, runtime roots의 세 descriptor를 모두 먼저
고정하고 device/inode가 pairwise distinct인지 확인한 후에만 읽는다. 각 파일은 initial
`fstat` size의 bounded exact read와 EOF 확인, post-read `fstat`을 수행하며 세 파일을
모두 읽은 뒤 전체 descriptor를 다시 `fstat`한다. 비교 항목은 device, inode, mode,
link count, UID/GID, size, mtime, ctime이다. load 중 path가 교체되어도 pathname을
다시 조회하지 않으므로 결과는 pinned inode의 기존 snapshot이거나 안전한 오류이며
replacement 내용일 수 없다. pinned inode의 ctime/link count 변화가 관측되면 전체
결과를 버린다. decode와 role binding 및
cross-role verifier 구성이 끝난 뒤 descriptor를 닫으며 request 처리 중 다시 열지
않는다. 비-Linux build와 `openat2`를 지원하지 않는 Linux는 fallback 없이
fail-closed한다. 이 snapshot은 세 파일의 공통 rollout generation 자체를 증명하지
않으므로 readiness는 이후 signature, release-derived requirements, live probe가 모두
성공한 경우에만 성립한다.

`httpTimeout`은 30초 이하, `dispatchStartTimeout`은 5분 이하,
`maximumEvidenceAge`는 24시간 이하로 fail-closed 검증한다.

production dependency의 celld build digest와 state-app application digest는 이
YAML에서 받지 않는다. 서명 검증된 release manifest의 정확한 artifact digest에서
파생하여 live probe와 conformance evidence의 descriptor에 함께 결속한다.
파생은 하나의 깊은 복사된 manifest snapshot에서 두 role을 함께 선택해야 하며,
`celld`와 `state-app` component에 요청 architecture 또는 `any`로 적용 가능한
artifact가 각각 정확히 하나일 때만 성공한다. 현 manifest schema에는 component
내 artifact의 runtime identity purpose를 구분하는 field가 없으므로, 둘 이상의
applicable artifact 중 첫 항목, 정렬 결과, 파일 이름 규칙으로 하나를 추측하지
않는다. release manifest의 lowercase 64-hex `sha256` 값에는 `sha256:` prefix를
정확히 한 번 붙이고 재hash하지 않는다. celld build digest는 실행 중인 executable의
hash이므로, celld artifact가 `gzip-single-file-v1` extraction provenance를 가지면 archive
`sha256` 대신 함께 서명된 `extractedExecutableSha256`에 같은 규칙을 적용한다.
이 결과는 설치 또는 runtime artifact bytes를
직접 hash한 attestation이 아니라 signed manifest에서 인증한 expected digest pair이며,
그 자체만으로 readiness가 아니다. production requirements constructor는 이 opaque
pair 전체와 instance/domain/epoch/age/필수 atomic-group policy를 함께 받아 immutable
seal을 만들고, raw digest string으로 직접 조립했거나 생성 후 한 field라도 바뀐
requirements를 signature 검증이나 live probe 전에 거부한다. 따라서 서로 다른 release
snapshot의 celld와 state-app digest를 production admission에 결합할 수 없다.
offline conformance signer와 live runtime signer는 서로 다른 trust domain이다.
`conformanceRootsFile`과 `runtimeRootsFile` 사이에는 key ID뿐 아니라 Ed25519
public-key material도 재사용할 수 없으며, 하나라도 겹치면 startup은 실패한다.
각 trust-roots 파일은 다음의 role-tagged JSON envelope를 사용한다.

```json
{
  "schemaVersion": 1,
  "trustDomain": "conformance-evidence",
  "roots": [
    {
      "keyId": "conformance-root-1",
      "algorithm": "ed25519",
      "publicKey": "canonical-padded-standard-base64"
    }
  ]
}
```

runtime roots의 `trustDomain`은 정확히 `runtime-probe`여야 한다. 각 파일에는
1..64개의 root가 있어야 하고, 같은 파일 안에서도 key ID 또는 32-byte public-key
material을 재사용할 수 없다. `publicKey`는 개행 없는 canonical padded standard
base64이고 `algorithm`은 정확히 `ed25519`이다. Decode한 public key는 canonical
Edwards25519 point encoding이어야 하며 identity, low-order point, torsion component가
있는 mixed-order point를 거부하고 prime-order subgroup에 속해야 한다.

`productionEvidenceFile`은 다음 schema version 1 JSON object이다.

```json
{
  "schemaVersion": 1,
  "descriptor": {
    "schemaVersion": 1,
    "backendKind": "celld",
    "buildDigest": "sha256:<64-lowercase-hex>",
    "applicationDigest": "sha256:<64-lowercase-hex>",
    "instanceId": "state-node-1",
    "transactionDomainId": "state-domain-1",
    "durabilityClass": "crash-durable-rpo0",
    "conformanceRunId": "conformance-run-1",
    "conformanceDigest": "sha256:<64-lowercase-hex>",
    "runtimeKeyId": "runtime-root-1",
    "probeEpoch": 1,
    "productionEligible": true,
    "atomicGroups": ["command-receipt", "effect-lifecycle"]
  },
  "issuedAtUnix": 1788048000,
  "expiresAtUnix": 1788051600,
  "keyId": "conformance-root-1",
  "algorithm": "ed25519",
  "signature": "canonical-padded-standard-base64"
}
```

Digest는 정확히 `sha256:`과 64개의 lowercase hex이고, ID와 atomic-group 이름은
`[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}`이다. `probeEpoch`와 `issuedAtUnix`는 양수이고
`expiresAtUnix > issuedAtUnix`여야 한다. `atomicGroups`는 1..64개의 고유한 이름을
strict lexicographic ascending order로 가진다. `backendKind: celld`는
`durabilityClass: crash-durable-rpo0`와 `productionEligible: true`를 요구한다.
구조 검사용 `backendKind: reference-memory` descriptor는 정확히
`durabilityClass: process-local`과 `productionEligible: false`만 허용하지만 production
requirements에는 합격할 수 없다. `algorithm`은 정확히 `ed25519`이고 `signature`은
64-byte Ed25519 signature의 canonical padded standard base64이다.

evidence decoder는 이 envelope와 descriptor의 구조적 유효성만 검증한다. signer
trust, freshness, 배포 요구사항, live probe는 release manifest에서 파생한 요구사항과
분리된 두 trust domain을 전달받은 production verifier가 함께 검증해야 하며, decode
성공 자체는 readiness를 의미하지 않는다.

live probe의 서명 주체는 state-app Worker가 아니라 celld native runtime boundary다.
state-app에 runtime private key나 자체 작성 descriptor를 주어 celld build와 crash
durability를 application이 self-assert하게 해서는 안 된다. celld는 public Worker
listener와 같은 pinned loopback origin에서 다음 reserved route를 Worker dispatch보다
먼저 처리하며, state-app Worker에 이 path를 직접 전달하면 unsigned `404`여야 한다.

```text
POST /circulusd/state/v1/production:probe
Content-Type: application/vnd.circulusd.state-production-probe+cbor
Accept: application/vnd.circulusd.state-production-probe+cbor
Cache-Control: no-store
```

request는 canonical CBOR exact map
`{protocol, major, minor, schemaDigest, nonce}`이고, protocol은
`circulus.state-production-probe.v1alpha1`, version은 정확히 `1.0`, frozen
schema digest는
`sha256:33c8297cba9d6460e219e31e8c080927ed6275407c6eb159ea1f4d06fc87910f`,
nonce는 정확히 32-byte byte string이다. request는 256 bytes, depth 2, item 16을
넘을 수 없다. challenge는 비밀이나 authority가 아니므로 어느 credential
role의 HMAC header/key도 이 route에 재사용하지 않는다.

response는 status `200`, 같은 exact content type, `Cache-Control: no-store`, no content
encoding인 canonical CBOR exact map
`{protocol, major, minor, schemaDigest, descriptor, keyId, algorithm, signature}`이다.
descriptor는 evidence와 동일한 13개 exact member를 가지며, `algorithm`은
`ed25519`, `keyId == descriptor.runtimeKeyId`, signature는 정확히 64-byte byte
string이다. response는 32 KiB, depth 8, item 128, atomic group 64개를 넘을 수 없다.
application HMAC header가 붙은 response도 authority 혼합으로 거부한다. frozen
cross-language CBOR/signature vector는
`packages/protocol-types/fixtures/state-production-probe-v1alpha1.json`이다.

native signer는 boot 시 실제 celld build, 현재 load한 exact state-app bundle,
instance/domain, conformance identity, runtime key, probe epoch, production eligibility와
atomic group을 하나의 immutable snapshot으로 결속한다. request에서 descriptor field를
받거나 mutable field를 서명 도중 다시 읽지 않고, 오직 그 snapshot과 받은 nonce로
`ProbeSigningDigest`를 계산해 서명한다. key/application/domain 교체는 새 snapshot과
증가한 epoch로 수행한다. platformd의 exact `stateappclient.Client`는 동일 origin,
connection lifecycle, timeout/cancellation을 사용해 이 route를 호출하고, verifier는
response descriptor를 evidence와 exact-equal 비교한 뒤 runtime root로 signature를
검증한다. verifier는 최근 발급한 4096개의 challenge를 기억해 반복된 challenge(고장 난
entropy source)를 거부하고, 더 오래된 challenge는 잊는다. 발급 횟수에 평생 한도를 두지
않으므로 process 수명 동안 Session broker를 몇 개 만들든 검증이 계속된다. canceled probe가
return한 뒤에는 verified seal을 만들지 않는다.

production graph는 이 proof를 raw client와 별도로 전달하거나 durability boolean으로
재서술하지 않는다. Session event reader와 dispatch-start claimer는 각각 자신의 좁은
operational interface에 `ProductionProbe`를 함께 구현하고, private immutable
`stateappclient.Client` 하나로 operation과 probe를 모두 forward한다. probe 뒤에 client,
origin, route 또는 backend를 교체하는 setter/wrapper는 production adapter가 될 수 없다.
verifier는 이 exact adapter object를 seal하고, public Session/broker consumer constructor는
각각 `Verified[SessionEventPageReader]`와 `Verified[DispatchStartClaimer]`만 받는다.
self-reported crash durability, authoritative journal 또는 atomic fence boolean은 production
admission 근거가 아니다.

각 consumer는 caller가 verification 때 선택한 최소 요구사항을 그대로 신뢰하지 않고,
seal을 `Open`한 뒤 `command-receipt`와 `effect-lifecycle`을 자신의 고정 policy로 다시
`RequireAtomicDomain`한다. 두 adapter를 하나의 platform graph에 함께 넣을 때도 두 seal을
한 번에 검사해 transaction domain과 conformance identity가 같은지 확인하고, bootstrap
factory는 두 adapter를 동일한 exact client에서만 만든다. zero/invalid seal, group 부족
또는 domain mismatch는 authorization, state read,
claim이나 provider start 전에 실패해야 한다. reference-memory helper는 production
constructor와 같은 exported raw 경로를 제공하지 않는다. process restart나 celld/state-app
교체는 기존 adapter, seal과 consumer graph 전체를 폐기하고 새 challenge로 다시 구성한다.

reference `platformd`는 `--config /etc/pi-platform/config.yaml`,
`--release-manifest /usr/lib/pi-platform/release-manifest.json`,
`--release-trust-roots /etc/pi-platform/release-trust-roots.json`을 기본값으로 사용하며 세
경로와 control socket 경로는 canonical absolute non-root path여야 한다. startup factory는
validated configuration, signed release artifact pair, sealed fixed requirements, pinned
proof bundle, credential client 순서로 구성한다. credential client 하나에서 두 좁은
adapter를 만들고 같은 verifier/evidence/requirements로 순차 challenge한 뒤 두 seal을
함께 `RequireAtomicDomain`해야만 graph를 publish한다. 두 번째 probe, joint-domain 검사
또는 그 이후 취소가 실패하면 첫 seal을 포함한 전체 후보 graph를 버리고 client를 닫는다.

configuration과 release manifest/trust-root는 startup 중 각각 한 번 읽은 값이며 proof와
credential loader의 pinned batch와 합쳐 전역 원자 filesystem rollout을 증명하지 않는다.
릴리스 digest, evidence descriptor와 live response의 교차 검사가 불일치를 fail-closed하지만,
설치기는 이 파일들을 versioned generation으로 원자 배포해야 한다. bootstrap 실패 시 raw
경로, key, signature 또는 내부 오류를 control capability에 노출하지 않고 state/public
admission만 비활성화한다. 성공한 graph도 native signer와 restart conformance gate를
대체하지 않는다.

repository의 client/contract 구현만으로 celld 지원을 가정하지 않는다. pinned celld가
이 native signer와 immutable provenance를 실제 제공하고 process restart 때 기존 graph를
폐기하는 통합 conformance가 통과하기 전까지 `state.celld`는 `NOT_WIRED`를 유지한다.

두 형식은 exact case-sensitive member set을 사용한다. unknown/duplicate/missing/null
member, trailing JSON value, invalid UTF-8와 BOM을 거부하고 maximum nesting depth 32,
maximum token count 4096를 적용한다. evidence document는 최대 64 KiB,
trust-roots document는 최대 1 MiB이다. parser error는 document, signature, key
material을 포함하지 않는 고정된 범주의 오류여야 한다.

`maxResidentSessions`와 shard memory limit의 실제 reference 값은 Phase 0 benchmark 후 조정해야 한다. 숫자를 product invariant로 간주하지 않는다.

## 46. 리소스 Profile

### 46.1 Native sandbox resource profile

초기 reference profile은 §45 예시의 `resourceProfiles`(`light`, `standard`, `heavy`)다. 각 profile은 `cpu`, `memory`, `swap`, `pids`, `scratchDisk`, `commandTimeout`, `openFiles`를 모두 명시해야 하며, `swap`을 제외한 항목은 0일 수 없다.

`commandTimeout`은 TurnAuthority TTL의 제약을 받지 않는다. TTL을 초과하는 장기 command의 settlement는 §29.7의 renewal과 generation 검증으로 처리한다.

동일 logical profile을 backend별로 가능한 한 같은 semantics로 변환한다.

NsJail:

```text
cgroup v2 + rlimit + scratch quota
```

Docker:

```text
container cgroup/ulimit/storage quota
```

Firecracker:

```text
vCPU + guest memory + host cgroup + scratch disk size
```

backend 특성 때문에 정확히 동일하지 않은 항목은 capability response에 차이를 표시한다.

### 46.2 Agent shard profile

Native resource와 workerd shard resource는 별도다. reference 값은 §45 예시의 `agentShardProfiles`다. 각 profile은 `cpu`, `memory`, `maxResidentSessions`, `maxLifetime`을 모두 0이 아닌 값으로 명시한다.

Session별 V8 heap 숫자만으로 host memory admission을 결정해서는 안 된다. shard process RSS/allocator retention을 포함한 pressure metric을 사용한다.

### 46.3 Policy clamp

관리자는 user/extension별 최대 profile과 최소 profile을 지정할 수 있다. reference 값은 §45 예시의 `policy`다. `policy.users.defaultMaximumResourceProfile`은 필수이고, extension의 최소 profile은 모든 항목에서 기본 최대 profile 이하여야 한다.

requested resource는 policy 범위 밖으로 올라가거나 내려갈 수 없다.

## 47. 보안 경계

### 47.1 신뢰 대상

- host administrator
- platformd
- celld state application
- agentd SessionHost
- executord
- sandboxd binary 자체의 signed release
- object store service
- Extension/Environment Registry signing key

신뢰 대상이라도 최소 권한 원칙을 적용한다. 특히 `executord`는 host compromise로 이어질 수 있는 privilege를 가지므로 network/API surface를 매우 작게 유지한다.

### 47.2 잠재적 비신뢰 대상

- 사용자 입력
- model output
- 사용자 선택 extension
- extension configuration
- native binary
- stdio MCP server
- document/archive/media
- sandbox 내부 process
- 외부 LAN MCP server
- model provider/LAN service response

### 47.3 Trust boundary 요약

```text
Untrusted user/model content
       │
       ▼
Pi Worker isolate
       │ stable binding + TurnAuthority
       ▼
Broker policy boundary
       │
       ├── trusted state plane
       └── ExecutionProvider
               │
               ├── NsJail shared-kernel boundary
               ├── Docker shared-kernel boundary
               └── Firecracker microVM boundary
```

### 47.4 `shared-workerd` accepted risk

`shared-workerd`에서는 다음 위험을 수용한다.

> V8/workerd isolate escape가 발생하면 같은 workerd process에 resident한 다른 session과 tenant가 영향을 받을 수 있다.

중요한 정정:

- shared shard process memory에는 여러 resident session의 broker stub/opaque capability object가 존재할 수 있다.
- 따라서 "다른 tenant capability가 shard에 존재하지 않는다"고 가정해서는 안 된다.
- 대신 capability의 가치와 lifetime, revocation을 제한한다.

완화:

- 짧은 TurnAuthority
- server-side generation validation
- shard당 resident session 제한
- 짧은 shard maximum lifetime
- shard cgroup limit
- raw user secret 미보관
- object-store/celld/executord admin credential 미보관
- compromise 의심 즉시 generation 회전 + shard destroy

### 47.5 NsJail/Docker accepted risk

NsJail과 Docker는 host kernel을 공유한다.

> sandbox namespace/seccomp/cgroup escape 또는 host kernel exploit은 host compromise로 이어질 수 있다.

따라서 다음 workload는 Firecracker를 기본 권장한다.

- unreviewed arbitrary native binary
- 외부 사용자가 직접 제출한 hostile code
- parser exploit 위험이 높은 privileged workflow
- tenant 간 강한 kernel boundary가 요구되는 경우

NsJail은 lightweight이지만 "Firecracker와 동등한 보안"으로 표시해서는 안 된다.

### 47.6 NsJail specific trust

NsJail config, rootfs path, mount source, uid/gid map, seccomp policy는 trusted executord가 생성한다.

user/extension은 다음을 지정할 수 없다.

- raw nsjail CLI option
- raw config proto
- host bind path
- retained capability
- seccomp policy string
- cgroup path
- network interface name
- host UID/GID map

### 47.7 Firecracker boundary

Firecracker를 사용해도 host-side `executord`, jailer, KVM, kernel, device model은 TCB다. VM을 사용한다는 이유로 host network/jailer/API socket hardening을 생략해서는 안 된다.

### 47.8 Secret/credential blast radius

workerd shard에는 다음 credential을 저장하지 않는다.

- object store admin credential
- celld fleet/admin credential
- Docker socket
- `/dev/kvm`
- executord admin credential
- raw long-lived user secret

Native sandbox에도 기본적으로 위 credential을 주입하지 않는다.

### 47.9 Security policy monotonicity

최종 resolved policy는 다음 입력 중 가장 강한 요구를 만족해야 한다.

```text
server emergency policy
∩ tenant policy
∩ Registry assessment
∩ extension request
∩ user/session request
∩ host capability
```

사용자 입력이나 extension hook이 이미 적용된 최소 isolation/network/resource limit을 완화할 수 없어야 한다.

## 48. 감사 및 관측성

### 48.1 구조화 로그

필수 correlation field:

```text
timestamp
tenantId
userId
sessionId
turnId
effectId
runtimeRevision
workspaceId
agentShardId
placementGeneration
executionBackend
executionEnvironmentRevision
sandboxId
sandboxGeneration
invocationId
eventType
result
duration
resourceUsage
```

기본 로그에 저장하지 않음:

- prompt 전문
- model response 전문
- secret
- authority/capability material
- file content
- stdin/stdout 전체

### 48.2 Metric

Agent:

- active Pi Workers
- worker cold starts
- worker create failures
- shard resident sessions
- shard RSS / V8 heap aggregate
- shard pressure/recycle
- runtime activation/rollback
- turn queue length

Effect:

- effect prepared/dispatched/settled count
- uncertain effect count
- replay count by policy
- needs_confirmation count
- duplicate invocation hit
- requestDigest mismatch

Model:

- TTFT
- completion latency
- cancellation
- partial-stream failure
- provider retry

Execution:

- active NsJail sandbox
- active Docker sandbox
- active Firecracker VM
- sandbox cold start by backend/environment
- sandbox cache hit
- sandbox OOM
- command timeout
- process cancellation latency
- sandbox orphan cleanup

Workspace:

- materialize duration/bytes
- manifest scan duration
- blob upload/download
- workspace commit latency
- workspace conflict
- stale commit rejection
- invocation ledger dedup hit

Security:

- capability/authority rejection by reason
- stale generation rejection
- seccomp violation
- network policy rejection
- cross-tenant access denial

### 48.3 Audit Event

필수:

- extension install/remove
- Registry security assessment 변경
- Runtime Revision activate/rollback
- execution backend requested/resolved 변경
- ExecutionEnvironmentRevision 변경
- raw secret exposure
- network policy 변경
- admin policy 변경
- sandbox fallback, 허용된 경우
- generation rotation
- cross-tenant access reject
- NsJail/Docker/Firecracker sandbox security violation
- backup/restore

### 48.4 Tamper resistance

Audit sink는 최소한 단조 증가 sequence를 MUST 가진다. production profile에서는 hash chain과 periodic signed checkpoint를 SHOULD 사용하고, development profile에서는 MAY로 완화할 수 있다. 일반 application log가 audit authority가 되어서는 안 된다.

audit row는 그 row를 덮는 서명된 checkpoint가 있을 때에만 보존 대상에서 뺄 수 있다. reference 구현의 두 audit stream은 다음 규칙을 따른다.

**Credential audit** (`internal/authstate`, `internal/auditcheckpoint`):

- credential object(`auth:<tenantId>`)와 account object(`auth-accounts:<tenantId>`)는 현재 record, chain head, 열린 tail만 state에 둔다. tail이 segment 크기(기본 128 row, 최대 512)에 이르는 transaction은 그 row들을 같은 object의 immutable receipt(`auth-audit-segment.v1/<index>`)로 seal한다. 따라서 credential 변경과 그 audit row는 원자적으로 commit되고 state bytes는 traffic에 비례해 자라지 않는다. 검증은 열린 tail과 각 record의 최신 row를 대상으로 한다. 무한 chain을 가진 state schema 1은 migrate하지 않고 거부한다.
- checkpoint(`circulus.audit-checkpoint.v2`)는 chain prefix(head sequence, head digest)를 증명하며 head가 앞으로 나가도 유효하다. 따라서 동시 append가 publication을 막지 못한다. publisher는 서명한 뒤 같은 object의 transaction에서 그 위치가 아직 retained chain 위에 있는지 확인하고 immutable receipt로 publish한다. checkpoint는 credential 사용을 허가하지 않고 head가 최신임을 보증하지도 않는다.
- truncation(retention floor 전진)은 checkpoint가 고정된 public key로 검증되고, audit group·tenant·object·source·signer identity claim이 publisher와 같고, 같은 checkpoint가 그 object의 receipt로 durable하게 publish되어 있고, 그 head가 아직 retained 위치일 때에만 한다. floor는 뒤로 가지 않고 열린 tail로 들어가지 않으므로(마지막으로 seal된 row까지) checkpoint head보다 낮을 수 있다. floor 이하 row는 더 이상 제공하지 않으며 검증에도 필요하지 않다. credential record는 바뀌지 않는다. celld storage에는 receipt 삭제가 없으므로 seal된 receipt의 물리 회수는 native storage 유지보수 작업이다.

**State-app Audit cell** (Audit DO):

- Audit cell은 host clock을 가진다. append, checkpoint, prune, read, status의 authority 유효성은 caller가 보낸 `now`가 아니라 cell의 trusted 시각으로 판정한다. event `timestamp`는 caller의 주장이며 trusted 시각보다 5분 넘게 앞서면 `FAILED_PRECONDITION`으로 거부한다. chain 순서는 sequence이므로 timestamp는 앞 entry보다 작아도 된다. 따라서 미래 시각으로 찍힌 한 event가 이후 append, checkpoint, prune을 막지 못한다. checkpoint와 prune entry의 timestamp는 cell의 trusted 시각이다.
- aggregate 한도(3 MiB, 100,000 item)는 genesis 이후 전체가 아니라 retained segment에만 적용한다. 일반 append는 그보다 64 KiB / 1,024 item 낮은 append 한도에서 멈추므로 가득 찬 segment에도 checkpoint와 prune entry가 들어간다. `audit.` prefix event type은 일반 append에 쓸 수 없다.
- `record_audit_checkpoint`(capability `audit.checkpoint`)는 retained chain의 한 위치(sequence, hash)에 대한 Ed25519 서명 checkpoint를 `audit.checkpoint` entry로 append한다. 서명 대상은 claims `{tenantId, throughSequence, throughHash, keyId}`의 `circulusd.state-app.audit-checkpoint` domain structured digest 32 bytes다. 이 domain은 credential audit checkpoint와 다르므로 같은 key를 두 stream에 써도 한쪽의 서명이 다른 쪽에서 유효하지 않다. 이미 prune된 위치나 chain과 다른 hash를 덮는 checkpoint는 거부한다.
- `prune_audit_prefix`(capability `audit.prune`)는 retained checkpoint가 덮는 prefix를 한 번에 최대 1,000 entry까지 그 receipt, command index와 함께 제거하고 `audit.prune` entry를 append한다. 제거된 지점이 retention base가 되며, retained chain은 그 base부터 검증한다.
- retention base 안쪽에서 시작하는 read는 `pruned`와 retention base를 응답한다. receipt가 prune된 command의 재시도는 commit 여부를 더 이상 답할 수 없으므로 replay도 append도 하지 않고 `FAILED_PRECONDITION`으로 거부한다.
- `audit.status` RPC는 head, retention base, retained entry 수, 최신 checkpoint, capacity(encoded bytes와 item 수, append 한도와 hard 한도, append 한도 대비 80% 이상이면 `warning`, 95% 이상이면 `critical`)를 보고한다.
- checkpoint signer key는 trusted host binding `CIRCULUSD_STATE_AUDIT_CHECKPOINT_KEYS`(1–8개의 `keyId`, `publicKeyHex`)로 고정한다. key는 `internal/ed25519key`의 canonical prime-order 규칙을 따라야 한다. checkpoint가 이름 붙인 `(keyId, publicKey)`가 고정된 항목과 byte 단위로 같지 않으면 `PERMISSION_DENIED`로 거부하고, 같으면 고정된 key로 서명을 검증한다. caller가 가져온 key만으로는 충분하지 않다. prune은 덮는 checkpoint를 현재 고정된 key로 다시 검증하므로, binding에서 제거된 key의 checkpoint는 더 이상 prune을 허가하지 않는다. key 검증은 새 entry에만 적용한다. 이미 commit된 checkpoint·prune command의 재시도는 그 뒤 key가 교체되거나 binding이 없어져도 저장된 receipt를 재생한다.
- binding이 없으면 checkpoint와 prune만 `FAILED_PRECONDITION`으로 거부하고(fail closed) append와 read는 동작한다. binding이 malformed이면 checkpoint와 prune만 `FAILED_PRECONDITION`으로 거부하고 append와 read는 동작한다. 형식과 key rotation 절차는 `docs/reference/state-app-credentials.md`를 따른다.

### 48.5 Source map

Dynamic Worker source map/stack trace가 runtime에서 완전히 해결된다고 가정하지 않는다. Agent Bundle과 source map을 digest로 저장하고 platform-side error ingestion 단계에서 remap할 수 있어야 한다.

## 49. 장애 복구

장애 복구의 기본 원칙:

```text
Durable state decides what happened.
Ephemeral process state never decides what happened.
External ledger resolves uncertain effects when possible.
```

### 49.1 Agentd/workerd 장애

```text
agentd/workerd crash
    │
    ▼
Session DO placement lease/generation change
    │
    ▼
new agentd 선택
    │
    ▼
Dynamic Worker reconstruct
    │
    ▼
active TurnState + EffectRecord inspect
    │
    ▼
resume / settle / replay / confirm
```

기존 shard의 late request는 stale placement generation으로 거부한다.

### 49.2 Pi Worker eviction

Worker Loader cache에서 Worker가 사라져도 Runtime Revision과 Session DO state로 다시 생성한다.

extension `shutdown()` 호출을 복구 전제조건으로 삼지 않는다.

### 49.3 Effect crash recovery

effect crash recovery의 규범은 §35.7 복구 결정표 하나다. 요약:

#### `prepared`

dispatch permit이 존재한 적이 없으므로 외부 dispatch 이전임이 보장된다. 정상 실행 가능.

#### `dispatched`

현재 dispatch attempt의 외부 invocation ledger/provider request 상태를 조회한다.

```text
committed            → settlement만 재개
failed               → error로 settle
absent / unknown     → start claim이 없으면 replay policy 평가
                       start claim이 있으면 dispatch permit deadline + 시작 유예 뒤 replay policy 평가
inflight             → 대기 (abort 요청 시 deadline + 시작 유예 뒤 unknown과 같이 처리)
```

#### `blocked`

user confirmation, 외부 commit 증거, 또는 abandon을 기다린다. turn은 `needs_confirmation`이며 terminal이 아니다.

#### `externally_committed`

외부 operation은 다시 실행하지 않고 Session DO settlement만 재개한다.

### 49.4 Workspace commit window

Workspace commit 성공 후 Session DO crash:

```text
Session effect = dispatched
Workspace ledger = committed(commitId=C, revision=R)
```

복구 후 `externally_committed(C,R)` → `settled`로 진행한다.

### 49.5 NsJail sandbox 장애

```text
nsjail/sandboxd crash
    │
    ├── active process interrupted
    ├── uncommitted local file may be lost
    ▼
write lease fencing
    │
    ▼
last committed Workspace revision authority
    │
    ▼
new NsJail sandbox lazy-create
```

executord는 namespace/cgroup/control socket/scratch orphan을 reconcile한다.

### 49.6 Docker container 장애

NsJail과 동일한 workspace semantics를 사용한다. container local uncommitted state는 authority가 아니다.

### 49.7 Firecracker VM 장애

NsJail/Docker와 동일한 workspace semantics를 사용한다. VM memory state는 복구 대상이 아니다.

### 49.8 Executord 장애

restart 후:

```text
1. durable/host sandbox registry load
2. NsJail process/cgroup scan
3. Docker container label scan
4. Firecracker jail/process scan
5. ownership/generation validate
6. attach 가능한 healthy sandbox는 policy에 따라 재등록
7. 불명확하거나 stale한 resource는 quarantine/destroy
8. active effect는 Session DO가 recovery 결정
```

Executord가 process를 발견했다고 해서 그 process의 command가 성공했다고 추론해서는 안 된다.

### 49.9 celld 장애

celld의 object ownership/fencing와 object-store durable state를 사용해 복구한다. stale owner write가 수락되지 않는 것을 doctor/fault test로 검증한다.

### 49.10 Object Store 장애

- new durable commit fail-closed
- 성공하지 않은 write를 성공으로 응답 금지
- read-only degraded mode는 explicit admin policy
- 복구 후 consistency/CAS check
- workspace blob upload 성공 + metadata commit 실패 object는 GC의 two-epoch 삭제(§16.4.3)로 수거

### 49.11 Workerd escape 의심

```text
1. shard admission 중단
2. affected placementGeneration/authorizationGeneration rotate
3. shard 강제 종료
4. resident session interrupted 표시
5. 새 shard에서 session reconstruct
6. active effect recovery
7. audit/incident 기록
```

### 49.12 Host reboot

single-node reboot 후 다음 순서로 시작한다.

```text
object store
→ celld
→ platformd state readiness
→ agentd
→ executord reconcile
→ API admission
```

sandbox cache는 모두 없어도 정상 동작해야 한다.

## 50. 업그레이드

모든 component와 execution artifact는 release manifest로 고정한다. manifest의 형식, 필수 component, 예시는 §42.1을 따른다.

### 50.1 Upgrade order

```text
1. 새 air-gap bundle signature/digest 검증
2. state/object store backup
3. state migration dry-run
4. new Environment/Extension artifacts import
5. platformd compatibility check
6. state-app migration/deploy
7. 새 agentd/workerd shard 생성
8. 기존 session 순차 drain/re-placement
9. executord upgrade
10. 신규 sandbox부터 새 sandboxd/backend binary 사용
11. old sandbox는 max lifetime/drain으로 교체
12. conformance/doctor
13. rollback window 유지
14. old artifact GC
```

### 50.2 Runtime Revision과 platform upgrade

진행 중 Session의 extension/runtime configuration을 자동으로 새 버전으로 바꾸지 않는다. 다만 security emergency로 old workerd/runtime을 금지해야 하는 경우 admin policy가 강제 Runtime Revision migration을 수행할 수 있다.

### 50.3 Protocol compatibility

rolling upgrade 동안 다음 version pair의 compatibility matrix를 release manifest에 포함한다.

- platformd ↔ agentd
- platformd ↔ executord
- SessionHost ↔ Dynamic Worker ABI
- executord ↔ sandboxd
- state-app schema

지원하지 않는 pair는 connection/admission 단계에서 fail-closed한다.

### 50.4 Environment upgrade

ExecutionEnvironmentRevision은 immutable하다. package update는 기존 environment rootfs/image를 mutate하지 않고 새 environment revision을 만든다.

기존 sandbox는 old environment digest로 drain하고, 새 invocation부터 new digest를 사용할 수 있다.

## 51. 구현 단계

구현 단계는 experimental component와 새로운 protocol을 동시에 너무 많이 도입하지 않도록 vertical slice 중심으로 나눈다.

각 phase에는 명시적 컷 라인을 둔다. 일정 압박 시 Registry 서명 강제화의 유예, quota 세분화, `tenant-workerd`/`session-workerd` profile 등은 뒤로 미룰 수 있다. 그러나 §55 불변식과 §53.2/§53.5의 durable correctness 테스트는 어떤 컷에서도 제외하지 않는다. §53 acceptance matrix 전체가 상당한 구현량이므로 phase별 필수 부분집합을 conformance suite에서 태그로 관리한다.

저장소의 세부 작업 단위, 현재 순서, TDD/커밋 경계는
`docs/implementation-plan.md`에서 관리한다. 이 계획 문서가 본 SPEC의 MUST/MUST NOT을
완화할 수 없으며, 작업 단위의 `complete`는 `docs/acceptance.md`에 실제 외부 증거가
기록된 conformance `PASS`와 같은 의미가 아니다.

### 51.1 Phase 0A — Pi/workerd 실행 검증

목표:

- exact Pi commit/package와 stock workerd binary pin
- static SessionHost Worker
- Dynamic Worker Loader
- Dynamic Worker당 Pi 하나
- low-level Pi AgentEngine
- mock model binding
- mock tool binding
- lifecycle extension 2개
- in-memory/mock durable state

필수 test:

```text
✓ Pi core bundle이 허용되지 않은 Node builtin에 의존하지 않음
✓ one model/tool turn 완료
✓ two session global state 비공유
✓ deterministic hook ordering
✓ globalOutbound=null
✓ fetch/WebSocket/raw socket outbound deny
✓ infinite JS CPU 제한/worker failure 처리
✓ content-addressed runtime identity
✓ Worker kill 후 reconstruction
✓ shard RSS/cold-start benchmark
```

Go/No-Go:

- 필요한 Pi subset이 workerd에서 실행되지 않으면 full coding-agent port 중단
- 최소 agent loop/agent-core subset만 유지한 `pi-worker-runtime` 구현
- broad Node compatibility를 켜서 host privilege를 되살리는 방식은 금지

### 51.2 Phase 0B — Durable turn/effect state machine

실제 native backend 없이 mock external service로 구현한다.

범위:

- Session DO turn state
- EffectRecord
- TurnAuthority/fencing generation
- durable event cursor
- mock Workspace invocation ledger
- API Idempotency-Key
- fault injection framework

각 durable transition 전후에 kill/restart를 삽입한다.

```text
accepted
→ model_prepared
→ model_dispatched
→ model_settled
→ tool_prepared
→ tool_dispatched
→ tool_external_commit
→ tool_settled
→ completed
```

완료 조건:

```text
✓ duplicate external mutation 없음
✓ unsafe replay 없음
✓ stale agent request reject
✓ crash window마다 deterministic recovery outcome
✓ SSE reconnect snapshot/event replay
```

### 51.3 Phase 1A — NsJail single-node vertical slice

NsJail을 첫 lightweight provider로 구현한다. 이 단계에서는 environment 하나만 지원한다.

범위:

- platformd
- state-app/celld
- object store
- agentd/workerd
- executord
- sandboxd
- NsJailProvider
- `minimal-v1` 또는 `standard-v1` ExecutionEnvironmentRevision 하나
- materialized-manifest workspace
- content-addressed workspace blob
- local model gateway
- basic Auth/Tenant/ACL
- air-gap lightweight profile

제외:

- Docker
- Firecracker
- FUSE
- upstream computerd
- stdio MCP 장기 server
- browser/CUA
- dynamic environment composition

완료 조건:

```text
✓ offline install
✓ per-session Pi isolate
✓ native command through NsJail
✓ workspace commit/recovery
✓ seccomp/network/resource enforcement
✓ end-to-end durable turn/effect recovery
✓ platformctl doctor --profile lightweight
```

NsJail rootfs packaging이 운영상 예상보다 큰 장애가 되는 경우 DockerProvider를 먼저 구현할 수 있지만, 동시에 두 provider를 디버깅하며 Phase 1 correctness를 검증해서는 안 된다.

### 51.4 Phase 1B — Docker provider + long-lived process/MCP

범위:

- DockerProvider
- same sandboxd protocol
- `spawn/attach/writeStdin/wait`
- stdio MCP
- NsJail/Docker environment conformance
- sandbox cache key/scope auto
- rootless Docker optional

완료 조건:

```text
✓ same tool contract on NsJail/Docker
✓ stdio MCP selected backend에서만 실행
✓ process cancellation/backpressure
✓ workspace commit identical semantics
```

### 51.5 Phase 2 — 운영/보안 완성

범위:

- Registry signed assessment
- quota/GC
- backup/restore drill
- runtime staged activation/rollback
- extension state migration
- tenant-workerd/session-workerd
- shard pressure admission/recycle
- audit hardening
- secret exposure policy
- security emergency overlay
- upgrade protocol compatibility gates

이 단계까지 완료된 NsJail/Docker profile을 첫 production candidate로 삼는다.

### 51.6 Phase 3 — Firecracker

범위:

- FirecrackerProvider
- jailer
- rootfs/kernel builder
- vsock sandboxd
- TAP/netns/nftables
- unique UID/GID/vsock CID allocation
- no-NIC default
- NsJail/Docker/Firecracker conformance
- backend-specific cache coexistence

완료 조건:

```text
✓ hostile/high-risk profile can require Firecracker
✓ no silent fallback
✓ workspace switch has no filesystem migration semantics
✓ KVM unavailable reason explicit
✓ guest network default deny
✓ crash/recovery parity
```

### 51.7 Phase 4 — Sandboxed agent / multi-node / interactive services

범위:

- outer-isolated workerd
- unreviewed extension → session workerd + Firecracker policy
- agent node scheduler
- compute node scheduler
- mTLS internal RPC
- session re-placement
- sandbox rebuild on other node
- celld multi-node operational test
- browser/CUA `InteractiveServiceProvider`

Browser/CUA는 단순 `exec()`의 확장으로 억지로 표현하지 않고 화면/입력/long-lived service가 필요하면 별도 provider contract를 추가한다.

## 52. 주요 위험과 대응

| 위험 | 영향 | 대응 |
|---|---|---|
| Pi의 Node API 의존성 | workerd port 지연 | low-level Pi subset + AgentEngine adapter, Phase 0A gate |
| Pi와 플랫폼의 중복 state machine | crash 후 replay 모순 | Session DO 단일 durable program counter |
| workerd Worker Loader API 변화 | runtime bootstrap break | exact binary pin, compatibility/ABI digest, conformance |
| workerd sandbox escape | shared shard session/tenant 침해 | process scope 강화, outer isolation, shard limits, generation rotation |
| per-isolate memory control 부족 | shard OOM | process cgroup, resident limit, pressure admission/recycle |
| celld alpha/운영 안정성 | state plane 장애 | pinned release, abstraction, backup, fault tests, single-node 우선 |
| Cross-DO transaction 부재 | workspace commit 후 session 상태 불일치 | EffectRecord + Workspace invocation ledger + externalCommitId |
| unsafe tool replay | side effect 중복 | mandatory replay mode, idempotency/confirm/never |
| capability TTL 고정 env | 장기 session 만료/재발급 문제 | stable binding + per-turn authority |
| stale worker late write | double completion/corruption | turn/placement/policy fencing generation |
| extension snapshot이 authority화 | upgrade/restore 영구 block | snapshot은 optimization, durable state는 ExtensionState |
| extension hook patch 충돌 | 비결정/정책 우회 | deterministic composition + post-policy validation |
| native package 충돌 | sandbox image 선택 불가 | ExecutionEnvironmentRevision resolver |
| NsJail rootfs 관리 부재 | 운영/패키징 복잡도 | curated immutable rootfs artifact + canonical env builder |
| NsJail host kernel 공유 | kernel escape 시 host compromise | shared-kernel 명시, strict namespace/seccomp, high-risk는 Firecracker |
| NsJail config/mount injection | host path/privilege escape | executord-generated config, user raw option 금지 |
| Docker socket 노출 | host compromise | executord만 socket 접근 |
| Firecracker network/jailer 설정 오류 | host/LAN 접근 또는 격리 약화 | jailer, netns/nftables, doctor/fault tests |
| Workspace diff 누락 | 파일 유실 | post-exec canonical full manifest as correctness baseline |
| Symlink/device special file | workspace escape/semantic mismatch | restricted canonical filesystem subset |
| Backend 결과 차이 | 재현성 저하 | common environment manifest + conformance suite |
| Backend cache + session override 충돌 | 잘못된 sandbox reuse | full cache key + workspace-wide single write lease |
| stdio MCP에 one-shot API 사용 | protocol 불가/취소 문제 | spawn/attach/writeStdin/wait provider API |
| Secret가 persistent sandbox에 잔류 | credential exposure | invocation injection, exposure class cache key, optional destroy |
| Object store CAS 불일치 | celld state 손상 | install-time real CAS test |
| Orphan sandbox resource | privilege/resource leak | executord reconciler |
| Silent backend fallback | 예상보다 약한 isolation | default disabled, requested/resolved audit |
| Dynamic bundle supply-chain | extension compromise | hermetic build, lock, SBOM, signature, Registry assessment |
| API duplicate request | 중복 turn/session | Idempotency-Key durable dedup |
| Object/blob 누적 | disk exhaustion | quota + mark-and-sweep GC |
| 장기 tool 실행 중 authority 만료 | settle 거부/turn 실패 | TTL을 admission 상한으로 한정, lease-bound renewal, generation 기반 settle 검증 |
| 병렬 tool call 처리 미정의 | provider 호환성 문제/effect 중복 | 결정적 직렬화 규칙 + 순차 effect 불변식 |
| 대형 workspace full-scan 비용 | command당 지연 급증 | overlayfs diff, tree manifest, node-local blob cache, read-only invocation |
| celld durability 가정 미충족 | durable state 유실/모순 | §15.8 요구 계약, doctor durability/RPO 검증, 백업 RPO/RTO |

## 53. 필수 Acceptance Test

### 53.1 Session/Pi/Extension isolation

- 같은 extension을 두 session에 로드해도 global variable이 공유되지 않는다.
- 같은 user의 두 session도 lifecycle state를 공유하지 않는다.
- Alice extension이 Bob config/state를 읽을 수 없다.
- 동일 tool name 충돌 시 Runtime Revision 생성이 실패한다.
- runtime activation이 old active turn을 중간에 교체하지 않는다.
- old Worker drain 후 stale hook/effect 호출이 generation으로 거부된다.
- Worker eviction 후 `initialize()` 재실행으로 correctness가 깨지지 않는다.

### 53.2 Single durable state machine

- Session DO의 TurnState만 durable program counter로 사용된다.
- Pi adapter에 별도 authoritative operation journal이 없다.
- crash 후 현재 action을 "없는 record 추론"이 아니라 persisted state로 결정한다.
- future AgentHarness adapter를 사용해도 duplicate program counter가 생기지 않는 conformance contract를 가진다.
- 하나의 turn에서 두 개 이상의 effect가 동시에 `dispatched` 상태가 되지 않는다.
- 복수 tool call을 포함한 model 응답이 선언 순서대로 직렬 실행되고 각 결과가 순서대로 settle된다.
- turn queue는 enqueue sequence의 strict FIFO이며 timestamp와 caller priority가 순서를 바꾸지 않는다(§34.1).
- 취소된 queued turn은 FIFO 위치를 유지하다가 head가 될 때 `aborted`로 건너뛴다(§34.4).
- abort가 요청된 active turn은 active effect가 없거나 settle된 뒤 `finalize-abort`로 `aborted`에 도달한다(§34.4).

### 53.3 Worker Loader

- required compatibility date가 Runtime Revision에 pin된다.
- compatibility flag change가 runtime identity digest를 바꾼다.
- loader cache logical name 재사용으로 old code가 잘못 재사용되지 않는다.
- globalOutbound가 차단된다.
- direct fetch/WebSocket/raw socket smoke test가 실패한다.
- workerd shard cgroup memory/CPU limit이 적용된다.

### 53.4 Turn Authority/Capability

- forged workspace ID로 다른 workspace 접근 불가.
- 다른 session authority 재사용 불가.
- expired TurnAuthority 거부.
- turn lease generation 회전 후 stale request 거부.
- placement generation 회전 후 old shard 거부.
- authorization generation 회전 후 이전 권한 거부.
- long-running session에서 env bearer token 교체 없이 새 turn authority 발급 가능.
- authority TTL을 초과하는 native command(예: heavy profile 30분) 실행 중 renewal로 settlement가 성공한다.
- lease invalid 또는 generation 회전 이후의 renewal 요청은 거부된다.
- trusted turn lease policy 아래에서 lease는 turn이 active가 될 때 발급되며 queue 대기 중에 만료되지 않는다(§34).
- lease 갱신은 lease를 줄이지 않고 fence와 event sequence를 바꾸지 않으므로 이미 발급된 grant와 permit이 유효하게 남는다(§34).
- lease 갱신은 activation + `maxTurnWallClock`을 넘지 못하고, 그 deadline에 닿은 lease가 만료된 turn은 새 broker call을 받지 못한다(§34).

### 53.5 Effect recovery fault matrix

다음 각 boundary 직전/직후 process kill을 자동 주입한다.

```text
turn.accepted
model.prepared
model.dispatched
model.start_claimed
model.settled
tool.prepared
tool.dispatched
tool.start_claimed
external.commit
tool.settled
turn.completed
```

검증(§35.7 복구 결정표의 모든 칸):

- `safe`와 `idempotency-key`만 자동 재시도하며, 재시도는 같은 invocation ID와 attempt + 1을 사용한다. `idempotency-key`는 동일 key 사용.
- `never` uncertain effect 재실행 안 함.
- `confirm`은 effect `blocked`, turn `needs_confirmation`. 이후 turn은 queue에서 기다린다.
- externally committed effect는 재실행 없이 settle.
- start claim 뒤 kill: ledger가 `absent`/`unknown`이면 dispatch permit deadline + 시작 유예 전에는 전이가 없고, 그 뒤에 replay policy대로 종결한다. 같은 attempt는 다시 시작되지 않는다.
- abort가 요청된 `inflight` effect는 deadline + 시작 유예 뒤 종결되어 turn이 `aborted`에 도달한다.
- 종결 뒤 도착한 외부 fact는 settled effect를 바꾸지 않는다.

### 53.6 Runtime Revision

- candidate health check 실패 시 activeRevision 유지.
- candidate state migration 실패 시 old state/revision 유지.
- CAS activation 전 새 revision으로 user turn admission 안 됨.
- activation 후 old Worker의 new turn admission 거부.
- rollback은 다음 turn runtime만 변경하고 이미 발생한 side effect를 되돌린다고 주장하지 않음.

### 53.7 Execution Environment Resolution

- extension package requirement 합집합이 curated environment 하나로 resolve된다.
- version conflict 시 session creation 실패.
- backend artifact가 없는 environment에서는 해당 backend 선택 불가.
- environment digest 변경 시 sandbox cache miss/new sandbox.
- extension이 raw Docker image/NsJail rootfs/Firecracker path를 임의 지정할 수 없다.

### 53.8 Workspace filesystem

- direct write가 Workspace DO revision으로 durable하다.
- file create/modify/delete/rename/chmod가 manifest diff에 반영된다.
- absolute symlink 거부.
- workspace 밖으로 escape하는 symlink 거부.
- device/FIFO/socket durable commit 거부.
- large file blob upload + metadata commit 동작.
- sandbox kill 후 last committed revision 복원.
- stale sandbox commit 거부.
- 동시에 두 mutable writer lease 획득 불가.
- write 권한 없는 invocation이 lease 없이 실행되고 `/workspace` write가 차단된다.
- overlayfs diff를 지원하는 구성에서 overlay mutation set과 full-scan diff 결과가 동일하다.
- write lease 대기열은 strict FIFO이며 queue token을 가진 재시도는 원래 위치를 유지한다(§18.1).
- write lease 갱신은 다음 `renewalSequence`만 받고 `maximumHoldDeadline`을 넘지 못한다. 만료 뒤의 갱신과 commit은 실패한다(§18.1).
- 오래된 revision이 읽기용으로 고정되어도 새 commit은 진행된다. 재시작 후 고정된 snapshot은 읽을 수 있고 GC가 그 객체를 보존한다. 연속 구간 밖에서 고정이 해제된 revision의 materialization은 `FAILED_PRECONDITION`으로 거부한다. archive된 invocation의 commit replay와 ledger 조회 결과는 유지된다(§18.3).
- `deleting` 또는 `deleted` object의 protection은 `OBJECT_DELETING`으로 실패하고, 그 object를 참조하는 revision은 commit되지 않는다(§16.4.2).
- 한 GC epoch에서만 mark되지 않은 object는 삭제되지 않으며, protection이 먼저 성공한 object의 deletion CAS는 실패한다(§16.4.3).

### 53.9 Workspace cross-DO commit

- Workspace commit 성공 직후 agent kill.
- Session effect는 unsettled 상태로 남음.
- recovery가 Workspace invocation ledger를 조회.
- 동일 mutation을 다시 적용하지 않고 previous `workspaceCommitId`로 settle.
- same invocationId + different requestDigest는 reject.

### 53.10 NsJail

- USER/MOUNT/PID/IPC/UTS/NET namespace 적용.
- sandbox host UID/GID가 policy대로 매핑.
- rootfs read-only.
- `/workspace`/`scratch` 외 write 금지.
- host `/home`, `/root`, platform data, Docker socket, `/dev/kvm` 미노출.
- no_new_privs 유지.
- retained capability 없음.
- seccomp deny test 성공.
- cgroup CPU/memory/PID limit 적용.
- default network deny.
- timeout/cancel 시 process tree/cgroup 종료.
- sandboxd private UDS만 접근 가능.
- destroy 후 namespace/cgroup/veth/scratch cleanup.

### 53.11 Docker

- non-root UID.
- Docker socket 미노출.
- read-only rootfs.
- cap-drop ALL/no-new-privileges.
- CPU/memory/PID limit.
- default network deny.
- timeout 시 process tree 종료.
- private sandboxd UDS.

### 53.12 Firecracker

- jailer 사용.
- microVM마다 unique UID/GID.
- API socket 일반 사용자 접근 불가.
- control channel vsock.
- mode=none에서 guest NIC 없음.
- VM 종료 후 scratch 폐기.
- `/dev/kvm` 미지원 시 silent fallback 없음.

### 53.13 Backend coexistence/switch

- 같은 workspace에 NsJail/Docker/Firecracker cache가 존재해도 mutable lease는 하나.
- Session A NsJail, Session B Docker가 same workspace read 가능.
- sequential write 후 다음 backend가 latest committed revision을 봄.
- backend default 변경이 local uncommitted state migration을 시도하지 않음.
- cache key의 network/environment/security class가 다르면 reuse 안 됨.

### 53.14 MCP

- stdio MCP가 selected backend에서 실행.
- NsJail 선택 시 NsJail 밖에 server process 생성 안 됨.
- Docker 선택 시 container 밖에 server process 생성 안 됨.
- Firecracker 선택 시 guest 밖에 server process 생성 안 됨.
- multiple JSON-RPC request를 같은 long-lived process에 전달 가능.
- cancellation과 server death 처리.
- denied MCP tool 실제 call 단계에서도 거부.
- credential raw value가 Pi Worker에 전달되지 않음.
- server-initiated sampling/elicitation 요청이 기본 거부되고 audit에 기록됨.
- MCP protocol version pin 불일치 시 fail-closed.

### 53.15 Secret

- proxy-only secret raw value가 sandbox/Worker에 없음.
- sandbox-env/file secret 사용 audit.
- temp file cleanup.
- secret exposure class 변경 시 sandbox reuse policy 적용.

### 53.16 API/SSE

- duplicate `Idempotency-Key` turn create가 하나의 turn만 생성.
- same key + different body digest는 conflict.
- SSE disconnect/reconnect 후 durable event 중복 없이 복원.
- ephemeral delta loss가 durable turn state를 손상시키지 않음.
- 오류 응답이 §36.13의 `code`, HTTP status, `requestId`를 가진 JSON이며 다른 subject의 결과나 내부 경로를 싣지 않음.
- canonical text가 아닌 입력(Unicode 15.0.0 NFC가 아니거나 연속 non-starter가 30개를 넘는 text)을 고쳐 쓰지 않고 거부함(§17.4.1).

### 53.17 ACL/quota

- 다른 tenant resource ID를 알아도 접근 불가.
- workspace member/owner role 적용.
- sandbox/session/blob quota 초과 admission 거부.
- quota 거부가 partial durable mutation을 남기지 않음.

### 53.18 Install/upgrade

- internet blocked clean Linux에서 lightweight profile 설치.
- Docker profile이 KVM 없이 설치.
- Firecracker profile이 Docker 없이 설치.
- full profile이 세 backend availability를 독립 검증.
- object-store CAS failure 시 state plane start 금지.
- unsupported internal protocol version fail-closed.
- upgrade rollback window 동안 previous runtime artifact 유지.
- 설치 직후 doctor end-to-end turn 완료.

### 53.19 Retention과 audit

- credential·account audit chain의 tail이 segment 크기에 이르면 seal되고, state 크기가 traffic에 비례해 자라지 않는다(§48.4).
- audit prefix는 그 prefix를 덮는 서명된 checkpoint가 있을 때에만 제거된다. 고정되지 않은 key나 binding에서 제거된 key로 서명한 checkpoint는 prune을 허가하지 않는다(§48.4).
- 일반 append가 한도에서 멈춘 Audit segment에도 checkpoint와 prune entry가 들어간다(§48.4).
- Model/MCP Gateway native state에서 settle된 invocation은 settled retention이 지난 뒤에만 정리되고, 결과가 확정되지 않았거나 진행 중인 invocation은 settled retention 경과만으로 정리되지 않는다(§27.8, §28.4).
- PAT의 첫 사용과 사용 audit 간격이 지난 사용은 durable하게 기록된다(§37.10).

### 53.20 인증과 control socket

- 로그인 성공/실패, lockout, PAT 발급/사용이 audit에 기록된다(§37.10).
- 만료되었거나 revoke된 PAT는 거부된다(§37.10).
- 계정이 없는 username의 login 실패는 tenant별 고정 크기 record에만 기록되고 account audit chain을 늘리지 않는다(§37.10).
- control socket은 기본 `0600`이며 group을 지정한 경우에만 그 group에 `0660`으로 열린다. allowlist에 없는 UID는 그 group의 member여도 거부된다(§37.9).

## 54. 최종 권장 기본 구성

기능-complete reference deployment의 구성을 개념적으로 요약하면 다음과 같다. 이 블록은 §45 설정 schema의 문서가 아니다. `agent.shard.boundedResidentSessions`, `workspace.provider`, `state.turnAuthority`, `capability`, `extensions`, `sandbox`처럼 schema에 없는 key를 포함하므로 parser 입력으로 쓸 수 없다. 설정 parser는 기본값을 채우지 않으며 실제 설정 문서는 §45의 예시를 따른다.

```yaml
agent:
  perSessionIsolate: true

  defaultIsolation:
    processScope: shared
    outerIsolation: none

  shard:
    boundedResidentSessions: true
    cgroupLimits: true
    recycleOnPressure: true

execution:
  allowUserSelection: true

  allowedBackends:
    - nsjail
    - docker
    - firecracker

  # Full profile의 compatibility-oriented default.
  # Lightweight profile은 nsjail을 default로 override한다.
  defaultBackend: docker

  sandboxScope: auto
  fallback:
    mode: disabled

workspace:
  provider: celld
  projectionMode: materialized-manifest
  authoritativeState: workspace-do
  contentStore: content-addressed
  mutableWriterLimit: 1

network:
  defaultMode: none

state:
  turnAuthority: session-do
  effectAuthority: session-do
  workspaceAuthority: workspace-do

capability:
  model: stable-binding-plus-turn-authority
  serverSideGenerationCheck: true

extensions:
  unreviewedPolicy:
    processScope: session
    outerIsolation: firecracker

sandbox:
  agent: sandboxd
  lazyStart: true
  persistentProcessState: false
```

### 54.1 사용자 UI

기본 사용자 선택은 단순하게 유지한다.

```text
Extensions
    필요한 기능 선택

실행 환경
    NsJail      Lightweight
    Docker      Container
    Firecracker MicroVM

리소스
    Light
    Standard
    Heavy
```

각 backend 옆에는 다음 정보만 명확히 보여준다.

- host kernel 공유 여부
- 현재 available 여부
- extension/environment compatibility
- 예상 startup/resource class

Agent Isolation은 기본적으로 admin/Registry policy가 자동 결정하고 고급 설정에서 더 높은 격리만 요청할 수 있게 한다.

### 54.2 권장 선택

- 내부 curated CLI/문서 tool, 낮은 overhead 우선 → NsJail
- OCI 호환성과 범용 toolchain 우선 → Docker
- hostile/unreviewed native code 또는 강한 tenant boundary → Firecracker

이 분류는 absolute security ranking이 아니라 reference policy다. NsJail/Docker는 shared-kernel class라는 사실을 UI에서 숨기지 않는다.

## 55. 최종 아키텍처 불변식

구현 전반에서 다음 규칙을 깨뜨려서는 안 된다.

```text
1. 하나의 session은 하나의 Pi Worker isolate를 가진다.

2. 같은 사용자의 서로 다른 session도 Pi instance/global state를 공유하지 않는다.

3. 선택된 extension은 해당 session의 Pi Worker 안에서 lifecycle graph를 구성한다.

4. 설정/extension/workerd compatibility 변경은 새 Runtime Revision으로 처리한다.

5. Session/turn에는 authoritative durable program counter가 정확히 하나만 존재한다.

6. 초기 authority는 Session DO이며 Pi AgentEngine은 step executor다.

7. Pi Worker/workerd shard는 authoritative state를 소유하지 않는다.

8. celld는 trusted state plane으로만 사용한다.

9. Workspace DO가 file metadata/revision/write lease의 최종 authority다.

10. file bytes는 content-addressed blob으로 저장할 수 있으나 sandbox local filesystem은 authority가 아니다.

11. 외부 effect는 exactly-once라고 가정하지 않는다.

12. 모든 side-effecting tool은 replay policy를 명시한다.

13. Workspace external commit과 Session settlement 사이 crash window를 정상적으로 복구해야 한다.

14. stale turn/placement/sandbox/authorization generation의 request는 거부한다.

15. Dynamic Worker env에는 long-lived raw bearer secret 대신 stable broker binding을 둔다.

16. turn별 실제 권한은 짧은 opaque TurnAuthority에 묶는다.

17. extension hook은 외부 side effect를 직접 수행하지 않고 Broker effect 경계를 사용한다.

18. extension snapshot/shutdown은 correctness의 authority가 아니다.

19. 여러 extension의 native package는 하나의 immutable ExecutionEnvironmentRevision으로 resolve한다.

20. native binary는 반드시 NsJail, Docker 또는 Firecracker ExecutionProvider를 통해 실행한다.

21. NsJail/Docker는 host kernel을 공유하며 Firecracker와 동일한 경계로 표현하지 않는다.

22. Docker/NsJail/Firecracker 선택과 Pi extension isolation은 별개의 정책이다.

23. extension/user는 host filesystem path, Docker socket, NsJail raw config, /dev/kvm을 지정/접근할 수 없다.

24. Dynamic Pi Worker는 기본적으로 직접 outbound network를 갖지 않는다.

25. Native sandbox network도 default deny다.

26. sandbox는 언제든 폐기하고 authoritative state에서 재생성할 수 있어야 한다.

27. sandbox reuse는 backend/environment/network/resource/security-class 전체 cache key가 같을 때만 허용한다.

28. workspace에는 backend별 cache가 공존할 수 있지만 mutable write lease는 하나다.

29. 사용자가 요청한 backend를 조용히 다른 backend로 바꾸지 않는다.

30. NsJail, Docker, Firecracker는 동일한 process/workspace semantics의 ExecutionProvider contract를 구현한다.

31. stdio MCP는 long-lived process API로 구현하며 one-shot exec를 가장하지 않는다.

32. API mutation은 idempotency semantics를 갖는다.

33. SSE/WebSocket stream loss가 durable turn outcome을 바꾸지 않는다.

34. Registry trust assessment는 extension manifest의 자기 주장으로 대체할 수 없다.

35. 설치 이후 인터넷 연결 없이 전체 기능과 복구가 동작해야 한다.

36. 하나의 turn에서 external effect는 한 시점에 최대 하나만 in-flight이며, 병렬 tool call은 결정적으로 직렬화한다.

37. TurnAuthority TTL은 신규 admission의 상한일 뿐이며, renewal은 유효한 turn lease와 generation에서만 허용되고 settlement 검증은 generation을 따른다.

38. celld state plane은 §15.8의 내구성 계약을 충족해야 하며, upgrade마다 재검증한다.
```

이 구조를 기준으로 일반 session은 저비용 workerd isolate로 높은 밀도로 실행하고, native 작업은 NsJail/Docker/Firecracker/unkernel 중 명시적으로 선택할 수 있다. Workspace와 turn state는 backend/process lifetime과 분리되어 있으므로 향후 browser, CUA, document generator, custom binary를 추가할 때도 core durable state model을 유지할 수 있다.



---

## Appendix A. 외부 컴포넌트 검증 기준

이 절은 2026-08-22 기준으로 외부 프로젝트의 공식 문서와 소스에서 확인한 사실을 정리한다. 구현은 항상 release manifest에 pin된 정확한 binary/source digest를 기준으로 다시 검증해야 하며, 이 절의 서술만으로 특정 버전의 동작을 가정해서는 안 된다.

### A.1 NsJail

`google/nsjail`은 OCI container engine이 아니라 Linux namespace, cgroup, rlimit, seccomp-bpf 및 제한된 filesystem view를 조합하여 프로세스를 격리하는 sandbox다. 공식 구현에서 USER, MOUNT, PID, IPC, UTS, NET, CGROUP 및 선택적인 TIME namespace, chroot/pivot-root, read-only bind mount와 tmpfs, cgroup v1/v2, rlimit, Kafel 기반 seccomp-bpf를 지원한다.

본 플랫폼은 NsJail을 다음과 같이 사용한다.

- NsJail은 `lightweight shared-kernel sandbox`이며 VM 보안 경계로 분류하지 않는다.
- 실행 환경의 rootfs, seccomp policy, mount graph와 uid/gid mapping은 사용자가 직접 지정하지 않고 `ExecutionEnvironmentRevision`에서 resolve한다.
- `executord`만 NsJail launcher와 host path를 제어한다.
- sandbox 내부의 control plane은 `sandboxd`이며 private Unix-domain socket으로만 접근한다.
- `no_new_privs`를 유지하고 capability를 제거하며, USER/MOUNT/PID/IPC/UTS/NET namespace를 기본 활성화한다.
- CPU, memory, PID 등의 hard quota는 host cgroup v2가 최종 authority이고 rlimit은 보조 제한으로 사용한다.
- network는 기본적으로 isolated network namespace이며, 허용 시에만 executord가 생성한 veth/netns/nftables 또는 proxy 경로를 사용한다.
- 임의의 hostile binary 또는 kernel attack surface가 중요한 workload에는 Firecracker를 우선한다.

### A.2 workerd

workerd는 V8 isolate를 사용하지만 공식 프로젝트도 이를 악의적 코드에 대한 hardened security sandbox로 간주하지 않는다. 따라서 `shared` 또는 `tenant` process scope는 신뢰된/검토된 extension의 비용 최적화 경계이며, 신뢰할 수 없는 extension에는 별도의 outer sandbox 또는 Firecracker 기반 격리를 사용한다.

Dynamic Worker 생성에 사용되는 workerd ABI, compatibility date/flags, loader ABI와 resource-limit semantics는 release manifest에 pin하고 Phase 0 및 업그레이드 conformance test에서 재검증한다.

### A.3 celld와 sandbox runtime

celld에는 플랫폼이 신뢰하는 state application만 배포하며 사용자 extension을 실행하지 않는다. Native sandbox의 filesystem 또는 process state는 authoritative state가 아니며, sandbox 종류와 무관하게 Workspace DO와 Session DO의 durable protocol이 최종 authority다.

### A.4 외부 컴포넌트 변경 대응

다음 변경은 일반 dependency update로 처리하지 않고 compatibility gate를 통과해야 한다.

- workerd binary, compatibility behavior 또는 Worker Loader ABI 변경
- Pi runtime/adapter ABI 변경
- celld state/storage protocol 변경
- NsJail binary, kernel namespace/seccomp/cgroup behavior 변경
- Docker daemon/runtime 또는 default seccomp behavior 변경
- Firecracker/jailer/kernel/rootfs 변경
- sandboxd protocol 변경

Compatibility gate가 실패하면 기존 runtime revision과 execution environment revision을 유지하고 업그레이드를 중단해야 한다.
