# harness (circulusd-test)

circulusd의 실제 Pi runtime 엔진(`@circulusd/pi-runtime`)을 그대로 가져와 한 턴을 끝까지
돌려보는 **아주 작은 에이전트 테스트용 프론트엔드/백엔드**입니다. circulusd 본체는 아직
프로덕션 워크로드 그래프가 완성되지 않았기 때문에, 이 하네스가 circulusd의 다음 요소를
인프로세스로 대신합니다. **프로덕션 코드가 아닙니다**: 아래 대체물은 SPEC 의 설계와 다르며
(세션 상태는 메모리에만, permit 은 하네스가 직접 서명, 한 프로세스가 모든 역할), 어떤 §53
상태도 올리지 않습니다. 2026-10-05 까지는 형제 저장소 `../circulusd-test` 였고, 그 히스토리를
그대로 `harness/` 로 들여왔습니다.

| circulusd 개념 | 여기서의 대체물 |
|---|---|
| Session durable object (turn/effect program counter) | `backend/src/session.ts` 의 인메모리 durable event log + 단일 active turn |
| Runtime Revision digest | 시스템 프롬프트·모델·도구 정의의 sha256 (`agent-config.ts`) |
| Model gateway (`model` effect) | `backend/src/providers/*` — 기본은 네트워크 없는 결정적 mock, 선택적으로 pi-ai 1.8.0 실제 프로바이더 |
| Executor / MCP (`external-tool` effect) | `echo`, `now`, `calculator` 는 `backend/src/tools.ts` 의 인프로세스 도구. `python` 은 기본값에서 **Pyodide** 를 세션마다 Node 권한 모델 자식 프로세스 하나에서 실행 (`backend/src/pyodide/`). `CIRCULUSD_TEST_SANDBOX=circulusd` 면 circulusd 의 **sandboxd** 를 WSL2 안에서 세션마다 하나씩 띄워 `SandboxProcessService` 로 실행 (`backend/src/sandbox/`, `sandbox/agent`) |
| Public API §36 / SSE | `backend/src/server.ts` (`POST /v1/sessions`, `POST …/turns`, `GET …/events`, abort, `Last-Event-ID` 재전송) |

엔진 자체(`LowLevelPiAgentEngine`, `createPiAgentCoreFactory`, 체크포인트 체인, effect request/settlement
digest 바인딩)는 `workspace:*` 의존성으로 `workers/pi-runtime` 을 직접 사용하며, 복사본이 없습니다.

## 실행

Node와 pnpm 버전은 [`.tool-versions`](../.tool-versions)에 지정되어 있습니다. 저장소 루트에서 의존성을 설치하고 하네스를 실행하세요.

```bash
corepack pnpm install --frozen-lockfile
CIRCULUSD_TEST_MODEL=mock CIRCULUSD_TEST_SANDBOX=off corepack pnpm harness:start
```

[로컬 채팅](http://127.0.0.1:8090/)에 `12*(3+4)`를 입력하면 계산기 도구가 `84`를 반환합니다. 이 예제는 Python을 끄고 내장 mock 모델을 사용합니다. Python을 쓰려면 `CIRCULUSD_TEST_SANDBOX=off`를 빼고 다시 시작하세요.

메시지 전송을 30초 안에 확인하지 못하면 **마지막 메시지 다시 보내기**를 누르세요. 다음 메시지로 작성 중인 내용은 그대로 두고, 같은 프롬프트와 `Idempotency-Key`를 다시 보냅니다. 서버가 해당 턴을 보관하는 동안에는 이미 접수된 턴을 다시 실행하지 않습니다. 이 버튼은 현재 화면에서 가장 최근에 전송을 확인하지 못한 메시지에만 표시되며, 접수 이벤트가 도착하거나 다른 메시지를 보내거나 세션을 바꾸면 사라집니다.

설치된 로컬 Ollama 모델로 실행하려면 `CIRCULUSD_TEST_MODEL=ollama:qwen3:8b corepack pnpm harness:start`를 사용하세요. 환경 변수 예시는 [`.env.example`](.env.example)에 있습니다. `harness/.env`를 두면 `harness:dev`와 `harness:start`가 읽습니다.

```bash
CIRCULUSD_TEST_MODEL=ollama:qwen3:8b                      # OLLAMA_HOST 또는 http://127.0.0.1:11434/v1 의 Ollama
CIRCULUSD_TEST_MODEL=ollama:qwen3:8b@http://gpu-box:11434/v1
ANTHROPIC_API_KEY=... CIRCULUSD_TEST_MODEL=anthropic:claude-sonnet-4-5
CIRCULUSD_TEST_MODEL=openai-compatible:<id>@<base-url>    # 그 밖의 OpenAI 호환 서버
```

`ollama:` 는 기동 시 Ollama 의 `/api/tags` 로 모델 존재 여부, context 길이, `tools`/`thinking` 능력을 확인합니다.
모델이 없으면 설치된 목록과 함께 종료하고, `tools` 능력이 없으면 경고 후 도구 정의를 보내지 않습니다.
thinking 을 지원하는 모델(qwen3 등)의 사고 텍스트는 `model.thinking` ephemeral 이벤트로 UI 에 흘러가며
durable 전사에는 남지 않습니다. 엔진과 무관하게 Ollama 모델의 툴 호출만 따로 확인하려면
`node harness/backend/scripts/ollama-probe.mjs [model] [base-url]`.

<a id="pi-tool-plugins"></a>

## 기존 Pi 도구 플러그인 가져오기

기본 export가 `pi.registerTool(...)`을 호출하는 로컬 모듈을 하네스 시작 시 불러올 수 있습니다. 예제로 이름을 받아 인사말을 반환하는 [greeting.mjs](examples/greeting.mjs)가 있습니다. 저장소 루트에서 실행하세요. Quick Start 서버가 이미 실행 중이면 Ctrl+C로 종료한 뒤 아래 명령으로 다시 시작합니다.

```sh
CIRCULUSD_TEST_PI_EXTENSION="$PWD/harness/examples/greeting.mjs" \
  CIRCULUSD_TEST_MODEL=mock CIRCULUSD_TEST_SANDBOX=off corepack pnpm harness:start
```

다른 터미널에서 다음 명령을 실행하거나, 브라우저 채팅에 같은 `/tool` 메시지를 입력하세요. mock 모델이 등록된 도구에 JSON 인자를 전달합니다.

```sh
node harness/backend/scripts/smoke-turn.mjs http://127.0.0.1:8090 '/tool greet {"name":"Ada"}'
```

출력에 `tool.completed greet -> "Hello, Ada!"`와 `turn.completed`가 표시됩니다. 도구 호출을 지원하는 실제 모델에는 도구의 이름·설명·인자 스키마가 전달되므로 자연어로 요청할 수 있습니다. 등록 여부는 `GET /v1/capabilities` 응답의 `tools`에서 `source: "pi-extension"`으로 확인할 수 있습니다.

기존 플러그인을 쓰려면 환경 변수에 해당 모듈의 **절대 파일 경로**를 넣고 서버를 다시 시작하세요. 의존성은 모듈에서 Node로 import할 수 있어야 합니다. 이 모듈은 백엔드 사용자의 파일·프로세스 권한으로 실행되고 같은 프로세스의 세션들이 공유하므로, 직접 작성했거나 신뢰하는 코드를 선택하세요.

- 모듈 하나에서 시작 시 여러 도구를 등록할 수 있습니다. 각 도구에는 고유한 이름, 설명, 객체 인자의 JSON Schema, `execute(toolCallId, params, signal)`가 필요합니다. 결과는 `content: [{ type: "text", text: "…" }]` 형식입니다. 여러 텍스트 블록은 줄바꿈으로 이어지며, `isError: true`는 도구 실패로 전달됩니다.
- 하네스는 직접 호출하도록 활성화된 도구를 가져옵니다. 선택 필드는 `label`, `defaultActive: true`, `exposure: "direct"`를 받습니다. 리플레이 정책은 `never`입니다.
- 이 어댑터는 Pi의 도구 등록 API 일부를 지원합니다. `pi.on` 이벤트, TUI, 명령 등록, 실행 컨텍스트를 사용하는 플러그인은 포팅이 필요합니다. 엔진에 직접 lifecycle 훅을 연결하는 방법은 [Pi 런타임 API](../workers/pi-runtime/README.md#import-a-pi-runtime-extension)를 참고하세요. [Pi 확장 API 원문](https://docs.pi.dev/latest/extensions)

## `python` 도구 실행 방식

`CIRCULUSD_TEST_SANDBOX` 로 고릅니다. 어떤 방식인지는 기동 로그, `/v1/capabilities` 의 `execution.python.mode`, UI 헤더에 드러납니다.

| 값 | 실행 | 격리 |
|---|---|---|
| `pyodide` (기본) | npm `pyodide` 패키지(Pyodide, WebAssembly 로 컴파일한 CPython)를 세션마다 Node 자식 프로세스 하나에서 실행 | Node 권한 모델로 파일 시스템·프로세스를 막음. **네트워크는 격리하지 않음** (아래) |
| `circulusd` | circulusd 의 `sandboxd` 를 nsjail/docker/unshare jail 안에서 세션마다 하나씩 실행 | 네트워크까지 막는 격리 샌드박스. Linux 또는 WSL2 필요 |
| `host` | 호스트의 CPython 을 백엔드 사용자로 그대로 실행 | **없음** (위험) |
| `off` | `python` 도구를 뺌 | - |

**production 플랫폼은 이것과 무관하게 SPEC 의 실행 backend 를 씁니다**(§7.2, Docker·NsJail·Firecracker `ExecutionProvider`). Pyodide 는
jail 백엔드를 띄울 수 없는 개발 환경(WSL 없는 macOS/Windows 등)에서도 하네스의 `python` 도구를 쓰기 위한 하네스 전용 런타임이며,
SPEC 의 backend 가 아닙니다.

### Pyodide (`CIRCULUSD_TEST_SANDBOX=pyodide`, 기본값)

- `harness/backend` 의 의존성인 `pyodide`(정확한 버전 고정)를 `node_modules` 에서 그대로 읽습니다. CDN, `micropip`, 패키지 다운로드는 쓰지 않으며
  (air-gapped 환경 가정) npm 패키지에 들어 있는 표준 라이브러리만 있습니다. pip 패키지·네이티브 확장, `subprocess`/`os.system`, 스레드는
  쓸 수 없고, 모델에게 주는 도구 설명에도 그렇게 적혀 있습니다. `asyncio.run` 은 동작합니다.
- **세션마다 Node 자식 프로세스 하나**(`backend/src/pyodide/child.ts`)가 인터프리터를 들고 있어(warm) 첫 호출만 Pyodide 를 읽고(약 2 초)
  이후 호출은 수십 ms 입니다. 자식은 다음 옵션으로 뜹니다.
  - `--permission`, `--allow-fs-read` 는 pyodide 패키지 디렉터리·`child.ts`·그 세션의 workspace 디렉터리만, `--allow-fs-write` 는 workspace 만.
    `--allow-child-process`/`--allow-worker`/`--allow-addons`/`--allow-wasi` 는 주지 않습니다. 환경 변수는 비웁니다(`NODE_OPTIONS` 상속 없음).
  - `--disallow-code-generation-from-strings`: Python 이 FFI 로 얻은 JS 함수의 `constructor`(= `Function`)로 임의 JS 를 만들 수 없게 합니다.
  - `--wasm-max-mem-pages`: 인터프리터 메모리 상한(기본 512 MiB, `CIRCULUSD_TEST_PYODIDE_MEMORY_MB`). 넘으면 Python 에 `MemoryError`.
- Python 의 `js` 모듈은 자식의 전역 객체가 아니라 빈 객체입니다(`jsglobals`). 세션의 workspace(호스트 임시 디렉터리 아래 세션별 디렉터리)는
  NODEFS 로 `/workspace` 에 마운트되고 작업 디렉터리가 됩니다. 그 밖의 경로(`/tmp`, `/home/pyodide` 등)는 프로세스 메모리 안의 파일 시스템이라
  호출 사이에 남지만 인터프리터가 다시 뜨면 사라집니다. workspace 는 `CIRCULUSD_TEST_SANDBOX_WORKSPACE_SIZE`(기본 `256m`)까지만 쓰기로 늘릴 수
  있습니다(넘으면 `ENOSPC`; 사고 방지용이며 경계는 아님).
- 호출마다 새 `__main__` 에서 `python script.py` 처럼 실행됩니다(전역 변수·이번 호출에서 import 한 모듈·`sys.argv`/`sys.path`/환경 변수·작업
  디렉터리는 매번 초기화). 인터프리터 자체는 재사용하므로, 이미 import 된 표준 라이브러리 모듈이나 builtins 를 고치는 스크립트는 같은 세션의
  다음 호출에 영향을 줄 수 있습니다. 종료 코드(`SystemExit`, 처리되지 않은 예외는 traceback 과 함께 1), stdin, 출력 상한·잘림 표시, 한 줄 코드
  복구는 다른 방식과 같습니다.
- 제한 시간을 넘기거나 턴을 abort 하면 그 세션의 자식 프로세스를 죽이고, 다음 호출에서 새로 띄웁니다(workspace 의 파일은 남음). Pyodide 가
  치명적 오류를 내면(예: 막힌 `posix.system`) 그 호출은 실패로 보고되고 역시 다음 호출에서 새로 뜹니다. 한 시간(`CIRCULUSD_TEST_SANDBOX_SESSION_IDLE`)
  놀거나 동시 세션 상한(`CIRCULUSD_TEST_SANDBOX_MAX_SESSIONS`, 기본 16)을 넘으면 가장 오래 쉰 세션의 자식이 내려가지만 workspace 는 남고,
  세션을 `DELETE` 하거나 세션이 메모리에서 밀려날 때 workspace 도 지웁니다. 기동 시 일회용 자식으로 `print('ok')` 를 돌려 보고(probe) 실패하면
  `python` 도구를 뺍니다.
- **네트워크는 격리하지 않습니다.** Node 24 의 권한 모델은 네트워크를 막지 않고, Python 은 Pyodide 의 FFI 로 자기 프로세스의 JavaScript 객체에
  닿을 수 있습니다. 자식은 Pyodide 가 제공하는 경로를 막아 둡니다: 모듈 hook 으로 Pyodide 가 쓰는 모듈(`node:fs`, `node:path` 등) 외의
  `import`/`require`(`node:net`/`node:tls` 소켓 계층, `ws`, `node:child_process`, workspace 나 `data:` URL 의 스크립트)를 거절하고,
  `fetch`/`WebSocket`/`XMLHttpRequest`/`EventSource` 와 `process.getBuiltinModule` 을 지운 뒤 Pyodide 를 읽습니다. 테스트가 이 경로들이 막혔음을
  확인하지만 **보장이 아니라 최선의 노력**입니다. 네트워크까지 격리해야 하면 `CIRCULUSD_TEST_SANDBOX=circulusd` 를 쓰세요.
- 테스트(`backend/test/pyodide-python.test.ts`)는 실행·stdout/stderr·종료 코드·traceback·stdin·제한 시간 뒤 재기동·abort·세션별 workspace 유지와
  삭제·출력 상한·한 줄 복구에 더해 경계마다 하나씩 검사합니다: workspace 밖(다른 세션 workspace 포함) 읽기/쓰기·심볼릭 링크 탈출 실패, 프로세스
  생성 실패, `js` 에 `process`/`require`/`fetch` 없음, `Function` 생성자 거절, Pyodide 의 소켓·`pyfetch`·`open_url`·`loadPackage(URL)` 이 로컬
  리스너에 닿지 않음, 메모리·workspace 상한.

### circulusd 샌드박스 (`CIRCULUSD_TEST_SANDBOX=circulusd`)

이 방식에서는 `python` 도구가 circulusd 의 `sandboxd` 안에서 실행됩니다.
circulusd 의 코드는 그대로 쓰고(수정 없음), 이 저장소는 circulusd 에 아직 없는 **session host + executord 역할**만 채웁니다.

- `harness/sandbox/bin/sandboxd`: circulusd 의 `cmd/sandboxd` 를 그대로 크로스 컴파일한 것 (`corepack pnpm harness:sandbox:build`; `bin/` 은 git 에 들어가지 않음).
- `harness/sandbox/agent` (Go, `harness/sandbox/bin/sandbox-agent`): executord 대역. circulusd 가 생성한 protobuf 타입
  (`api/generated/circulus/v1alpha`)과 같은 저장소의 `internal/sandboxrpc` 공유 클라이언트(`sandboxrpc.NewClient`)를 그대로 써서
  sandboxd 와 대화하며, wire protocol·launch 인증(request digest / nonce proof)·응답 검증은 이 공유 클라이언트가 맡습니다.
  호환성은 `internal/sandboxrpc/protocol_vectors_test.go` 의 공유 vector 와 Linux 전용 `harness/sandbox/agent/client_linux_test.go`
  로 검사합니다(`corepack pnpm harness:sandbox:test`). 에이전트는 Linux 또는 WSL2 안에서 돌며 다음을 합니다.
  1. 32 바이트 일회용 nonce 를 만들어 sandboxd 가 요구하는 대로 fd 3 으로 넘기고, jail 안에서 `sandboxd --backend ...` 을 띄웁니다.
  2. `ControlService.Handshake` 로 nonce 를 소비하고 nonce proof 를 검증한 뒤, 호출마다 `SandboxProcessService.Spawn` →
     (`WriteStdin`/`CloseStdin`) → `Attach` 스트림으로 stdout/stderr/exit 를 받습니다. 요청 메타와 `DispatchPermit`/`WorkspaceProtectionPermit`
     바인딩은 `internal/sandboxrpc` 가 fail-closed 로 검사하는 규칙을 따릅니다. permit 의 `value` 는 에이전트가 HMAC 으로 서명한 것이며
     state 가 발급한 것이 아닙니다(circulusd 본체에서는 executord 가 서명을 검증한 뒤 sandboxd 로 넘깁니다).
  3. 127.0.0.1 의 임시 포트에 작은 JSON API(`/v1/ready`, `/v1/run`, `/v1/sessions`)를 열고, Windows 쪽 백엔드(`backend/src/sandbox/`)는
     그것만 호출합니다. API 는 ready 라인에만 실리는 Bearer 토큰으로 보호됩니다(WSL2 는 loopback 포트를 Windows 의 모든 프로세스에
     노출하므로). nonce 는 WSL 밖으로 나가지 않습니다.
- **세션마다 sandboxd 인스턴스 하나**(jail 하나, tmpfs `/workspace` 하나). 세션 간에는 마운트/pid/net 네임스페이스와 sandboxd 자체가
  분리되어 다른 세션의 파일이나 프로세스에 닿을 수 없습니다. 첫 `python` 호출에 그 세션의 샌드박스를 띄우고(nsjail 약 0.5 초, docker 수 초),
  작업 디렉터리 `/workspace` 는 세션 안에서 호출 사이에 유지됩니다. 한 시간(`CIRCULUSD_TEST_SANDBOX_SESSION_IDLE`) 놀면 회수되고,
  동시 세션 상한(`CIRCULUSD_TEST_SANDBOX_MAX_SESSIONS`, 기본 16)을 넘으면 가장 오래 쉰 세션이 먼저 회수됩니다. 세션을
  `DELETE /v1/sessions/{id}` 하면 그 샌드박스도 내려갑니다. 회수·삭제·재기동 시 그 세션의 `/workspace` 는 사라집니다.
- sandboxd 의 idempotency 원장은 동시에 4096 키가 상한이지만 receipt 가 만료되므로(성공한 stdin·wait 는 남기지 않고 나머지는
  10 분 뒤 삭제) 에이전트는 RPC 횟수로 세대(generation)를 바꾸지 않습니다(`--ledger-budget` 은 받기만 하고 무시합니다). sandboxd 가
  죽거나 idempotency 원장이 가득 찼다는 `ResourceExhausted` 를 돌려주거나 응답을 멈추면(단항 RPC 는 35 초에 끊김) 그 세션의 sandboxd 만 다음 세대로 다시 띄웁니다. attachment 수나 메시지 크기 같은 다른 한도의 `ResourceExhausted` 로는 다시 띄우지 않습니다. 그 호출은 sandboxd 가 spawn 을 받아들이기 전에 실패한 경우에만
  한 번 다시 실행합니다(결과 앞에 `note:` 로 재기동과 workspace 초기화 사실이 적힘). spawn 뒤에 끊겼다면 스크립트가 이미 돌았을 수
  있으므로(`python` 의 replay 정책은 `never`) 다시 돌리지 않고 실패로 보고하며, 새 샌드박스는 다음 호출을 기다립니다.
- 기동 시 에이전트는 일회용 샌드박스를 띄워 `print('ok')` 를 실제로 돌려 보고(probe) 실패하면 종료하므로, 런처가 깨진 채로
  `python` 도구가 켜지는 일은 없습니다. 같은 때에 이전 에이전트가 비정상 종료하며 남긴 인스턴스 디렉터리(2 분 이상 지났고 제어 소켓이
  응답하지 않는 것; docker 면 그 컨테이너도)를 치웁니다. jail 감독 프로세스(nsjail/unshare)는 에이전트가 죽으면 함께 죽도록(`PDEATHSIG`)
  띄우고, 에이전트 종료 시 진행 중인 실행은 `Cancel` 로 끊습니다. 에이전트 자체가 죽으면(WSL 종료, OOM 등) 백엔드는 다음 `python`
  호출 때 에이전트를 다시 띄웁니다(30 초에 한 번까지; 모든 세션의 `/workspace` 는 사라짐). `/v1/capabilities` 의 `agentAlive`,
  `agentRelaunches` 로 확인할 수 있습니다.
- sandboxd 는 명령 매니페스트(`python3` 하나)에 있는 명령만 실행하고 제한 시간·출력 상한을 강제합니다. 턴을 중단(abort)하면
  백엔드가 에이전트 요청을 끊고 에이전트가 `Cancel` 을 보내 파이썬도 바로 죽습니다.

**launcher (`CIRCULUSD_TEST_SANDBOX_LAUNCHER`, 기본 `auto` = nsjail → docker → unshare 순으로 가능한 것):**

| launcher | sandboxd `--backend` | 격리 | 이전 개발 환경 기록¹ |
|---|---|---|---|
| `nsjail` | `nsjail` | NsJail 이 tmpfs 루트에 `/usr` 읽기 전용 bind, user/mount/pid/net/ipc/uts 네임스페이스, uid 매핑은 newuidmap, rlimit, no_new_privs. sandboxd 는 내부 root 로 CAP_SETUID/SETGID/KILL 만 가지고, 파이썬은 `setpriv` 로 subuid 에 매핑된 uid 1000 으로 실행 | O |
| `docker` | `docker` | 세션당 컨테이너: `--network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 512m --memory-swap 512m --user <uid>`, tmpfs `/workspace`, 이미지 기본 `python:3.14-slim`(`CIRCULUSD_TEST_SANDBOX_IMAGE`). nonce 는 컨테이너 stdin → fd 3. 제어 소켓은 `/mnt/wsl` 공유 tmpfs. **주의**: 비root `--user` 는 setuid 능력이 없어 sandboxd 와 파이썬이 같은 uid 로 돌며, 파이썬이 자기 세션의 sandboxd 를 죽이거나 제어 소켓을 건드릴 수는 있습니다(다른 세션·호스트에는 닿지 않음). 격리가 중요하면 nsjail 을 쓰세요 | O (WSL 안 docker.io 29.1.3) |
| `unshare` | `nsjail` (라벨) | util-linux `unshare` 네임스페이스 + 에이전트의 `jail-init`(mount(2)/pivot_root). 파이썬은 `prlimit`(nproc 256, as 2 GiB, fsize 512 MiB, nofile 512, core 0) 아래 `setpriv` 로 uid 1000 으로 실행, `/tmp` 는 64 MiB. nsjail 이 없을 때의 대역이며 seccomp 등은 없음 | O |

¹ 가져온 하네스의 개발 환경 기록입니다. 현재 호스트의 실행 증거나 production qualification을 뜻하지 않습니다.

어떤 launcher 인지는 기동 로그와 `/v1/capabilities` 의 `execution.python.launcher`, UI 헤더에 항상 드러납니다. 샌드박스를 못 띄우면
`python` 도구는 **빠집니다**(호스트 실행이나 Pyodide 로 조용히 대체하지 않음). 격리 없이 호스트 파이썬으로 돌리려면 `CIRCULUSD_TEST_SANDBOX=host` 를
명시해야 하고, `off` 는 도구를 끕니다.

준비물(WSL2 Ubuntu 기준): util-linux(`unshare`, `setpriv`), `uidmap`(`newuidmap`/`newgidmap`), `/etc/subuid`·`/etc/subgid` 의 사용자 항목,
그리고 nsjail(`~/src/nsjail` 에서 빌드해 `/usr/local/bin/nsjail` 에 설치됨). docker launcher 를 쓰려면 배포판 안의 `docker` CLI
(`apt install docker.io` + docker 그룹, 또는 Docker Desktop 의 WSL 통합). Windows 쪽에는 Go 툴체인.

```bash
corepack pnpm harness:sandbox:build      # sandboxd + sandbox-agent 를 GOOS=linux 로 빌드 → harness/sandbox/bin/
corepack pnpm harness:sandbox:test       # 에이전트의 프로토콜 규칙 테스트 (Go; 루트의 go test ./... 에도 포함됨)
CIRCULUSD_TEST_SANDBOX_LIVE=1 CIRCULUSD_TEST_SANDBOX_LAUNCHER=nsjail node --test harness/backend/test/sandbox-live.test.ts
# Windows/WSL2에서는 CIRCULUSD_TEST_SANDBOX_DISTRO=Ubuntu-24.04 로 준비된 배포판을 선택할 수 있습니다.
```

라이브 테스트는 격리(uid, cwd `/workspace`, 호스트 파일·네트워크·환경 없음), 세션 간 workspace 분리, 제한 시간, 키가 붙은 RPC 횟수와
무관한 workspace 유지, abort 취소를 선택한 launcher에서 검사합니다. 실행하려면 바이너리와 해당 launcher가 준비된 호스트가 필요합니다.
테스트 전용 `CIRCULUSD_TEST_SANDBOX_LIVE=1` 또는 명시적인 `CIRCULUSD_TEST_SANDBOX_LAUNCHER`/`DISTRO` 설정이 실행을 선택합니다.
이 설정이 모두 없으면 sandbox를 시작하거나 가용성을 probe하지 않고 이유와 함께 skip합니다. 명시적으로 선택한 경우 바이너리 누락,
기동 실패, probe 실패는 **테스트 실패와 nonzero 종료 코드**를 반환합니다. 진단은 최대 8개의 분류된 로그와 종료 코드만 포함하고,
원문 ready token·credential·오류 cause는 출력하지 않습니다.

`CIRCULUSD_TEST_SANDBOX_LIVE=0`은 명시적 비활성화입니다. launcher/distro 선택과 함께 쓰면 설정 오류이며, 알 수 없는 launcher나
빈 distro도 실패합니다. 이 테스트 설정은 앱의 `CIRCULUSD_TEST_SANDBOX=pyodide|circulusd|host|off`와 별개입니다.

### 공통 동작

도구 자체의 동작(모든 방식): stdout/stderr 만 돌아오고, 기본 30 초 제한(`CIRCULUSD_TEST_PYTHON_TIMEOUT_MS`), 스트림당 16 KiB 로 잘립니다.
코드는 64 KiB, stdin 은 256 KiB 까지 받습니다(circulusd 에이전트는 각각 100 KiB·1 MiB 에서 한 번 더 거절하고, 스크립트가 stdin 을 다 읽지 않고
끝나도 그 출력은 정상적으로 돌아옵니다).
작은 모델이 코드를 한 줄로 만들며 `\n` 을 문자 그대로 보내 SyntaxError 가 나면 문자열 리터럴 밖의 것만 줄바꿈으로 바꿔 한 번 재실행하고
결과 앞에 그 사실을 적습니다. mock 모델에서는 ```` ```python ```` 펜스 코드나 `python: print(2**10)` 형태가 이 도구로 라우팅되고,
UI 는 코드와 전체 출력을 접이식 블록으로 보여 줍니다.

검사와 테스트:

```bash
corepack pnpm -r --if-present check                      # 워크스페이스 전체 tsc (하네스 포함)
corepack pnpm --filter @circulusd/harness-backend test   # 도구·엔진·HTTP/SSE·Pyodide·live gate 단위 테스트; 라이브는 명시 선택 시에만 실행
node --test harness/backend/test/pyodide-python.test.ts  # Pyodide 런타임과 그 격리 경계만 (실제 Pyodide 를 띄움, 약 30 초)
node --test harness/backend/test/sandbox-gate.test.ts   # 실제 sandbox 없이 skip/실패/진단 및 missing-binary nonzero 종료 검증
```

## API 요약

[`curl`로 세션 생성부터 결과 확인까지 실행하는 예제](../api/README.md#run-a-turn-over-http)

```http
GET    /v1/capabilities
POST   /v1/sessions                                  -> 201 { sessionId, runtimeRevisionDigest, … }
GET    /v1/sessions                                  -> { sessions: [{ sessionId, lastEventId, activeTurnId, turns, … }] } (요약만)
GET    /v1/sessions/{id}                             -> snapshot (turns, transcript, lastEventId)
POST   /v1/sessions/{id}/turns   Idempotency-Key: k  -> 202 { turnId, replayed }   body: {"messages":[{"role":"user","content":"…"}]}
                                                        같은 키 + 같은 프롬프트 = 기존 turn 재전송(replayed: true); 같은 키 + 다른 프롬프트 = 409 IDEMPOTENCY_CONFLICT
GET    /v1/sessions/{id}/events  Last-Event-ID: n    -> text/event-stream
POST   /v1/sessions/{id}/turns/{turnId}/abort        -> 202
DELETE /v1/sessions/{id}                             -> 204
```

SSE 이벤트: `turn.accepted`, `checkpoint`, `model.started`, `model.thinking`(ephemeral), `model.delta`(ephemeral), `model.settled`,
`tool.started`, `tool.completed`(도구 출력 전체 포함), `turn.completed` / `turn.failed` / `turn.aborted`.
durable 이벤트에만 `id:` 가 붙고, 재접속 시 `Last-Event-ID` 이후만 다시 보냅니다.

## 알아둘 것

- 모든 상태는 프로세스 메모리에만 있습니다. 재시작하면 세션이 사라집니다. 메모리에 두는 세션은 `CIRCULUSD_TEST_MAX_SESSIONS`(기본 200)개까지이고,
  넘치면 턴이 돌고 있지 않은 가장 오래 쉰 세션을 비웁니다(그 세션의 SSE 스트림은 끊고 python 샌드박스도 내림). 사라진 세션을 보고 있던 UI 는
  스트림이 끊기거나 turn 제출이 404 를 받으면 새 세션을 시작합니다. 세션 하나도 durable 이벤트 5000 개, 전사 400 항목까지만 유지하고
  오래된 것부터 버립니다(`stream.open` 의 `firstEventId` 가 남아 있는 가장 오래된 이벤트). 프롬프트는 64 K 자, `Idempotency-Key` 는 256 자까지입니다.
- 모델 서버가 요청을 받고 아무 것도 보내지 않으면(멈춘 Ollama, 연결을 쥐고 있는 프록시) 스트림 이벤트 없이 120 초가 지난 뒤 `MODEL_STALLED`
  로 턴을 실패시킵니다(`CIRCULUSD_TEST_MODEL_STALL_TIMEOUT_MS`). 이벤트 사이 간격을 재므로 느리지만 살아 있는 스트림은 괜찮습니다.
  SSE 클라이언트가 읽지 않아 보낼 것이 4 MB 넘게 쌓이면 그 연결을 끊습니다(브라우저는 `Last-Event-ID` 로 다시 붙음).
- circulusd Pi 어댑터는 매 턴을 빈 상태에서 시작합니다(`turn_start requires a fresh adapter state`).
  채팅처럼 보이게 하려고 이전 턴의 user/assistant 텍스트를 모델 요청 직전에 앞에 붙이며
  (`CIRCULUSD_TEST_HISTORY=0` 으로 끌 수 있음), 붙인 개수는 `model.started` 이벤트의 `historyInjected` 로 보입니다.
  붙이는 양은 모델 context window(응답 여유분과 현재 요청을 뺀 것, 4 자 ≈ 1 토큰으로 계산)에 맞춰 오래된 턴부터 잘라 냅니다.
- 엔진 자체에는 스텝 상한이 없어서, 도구를 끝없이 부르는 모델은 abort 전까지 돌았을 것입니다. 턴 하나는 도구 호출 50 회, 엔진 스텝
  1000 회를 넘으면 `TOOL_CALL_LIMIT` / `TURN_STEP_LIMIT` 으로 실패 처리됩니다(`backend/src/turn-runner.ts`).
- `echo`/`now`/`calculator` 는 백엔드 프로세스 안에서 실행됩니다. `python` 은 Pyodide 자식 프로세스(기본) 또는 sandboxd 를 거치고, sandboxd 의 dispatch permit 은 이 저장소가 만든 것이며,
  실제 durable 저장소는 관여하지 않으며, 이 프로젝트의 결과는 circulusd `docs/acceptance.md` 의 어떤 §53 항목도 승격하지 않습니다.
