# Linux Threat Log Analyzer (리눅스 침해 종합 위협 로그 분석기)

Windows(.NET 8 WPF) 환경에서 리눅스 서버에 **관리자 SSH(`root` / `sudo`)**로 원격 접속하여 주요 시스템·서비스·웹 로그와 휘발성 침해 증거를 자동 수집하고, **특정 시점(1/3/5/7/10/30일전·특정일) 및 요일별 필터링**, **보안 위협 그룹 자동 탐지 및 상세 해석**, **IP·URL·HTTP 상태 코드 통계**를 한눈에 제공하는 종합 침해사고 분석 도구입니다.

---

## 주요 화면 미리보기

### 1. SSH 원격 로그 · 침해 증거 수집
관리자 SSH(`root` / `sudo`, 비밀번호 또는 개인키) 연결 테스트와 함께, 리눅스 배포판(Ubuntu/Debian, RHEL/CentOS/Rocky 등)별 대표 로그 경로 후보군을 자동 탐색하여 원격 수집합니다.

![SSH 원격 수집 화면](images/sample00.png)

### 2. 침해 분석 대시보드 & 보안 위협 상세 해석
기간(1일전, 3일전, 5일전, 10일전, 특정 N일전 하루, 사용자 지정) 및 요일(`월~일`) 필터링에 따라 KPI 지표와 **보안 위협 그룹**을 즉시 재집계하며, 선택한 위협에 대한 **MITRE ATT&CK 매핑, 한국어 보안 위협 상세 해석, 대응 권고, 탐지 원문 로그**를 우측 패널에 제공합니다.

![대시보드 및 보안 위협 상세 해석](images/sample01.png)

### 3. 시스템 · 휘발성 증거 점검 (프로세스 · 소켓 · 지속성 · 시계 오차)
대상 호스트의 OS/커널 및 **서버 시계 오차(Clock Skew)**를 자동 판별하고, 수집된 로그 후보 경로 현황, 의심 실행 프로세스(`ps auxwwf`), 백도어·취약 네트워크 소켓(`netstat / ss`), 지속성 설정(`.rhosts`, `ld.so.preload`, `authorized_keys`, `crontab`, 웹셸), 최근 변경 파일을 통합 점검합니다.

![시스템 및 휘발성 점검 화면](images/sample02.png)

---

## 핵심 기능

### 1. 리눅스 배포판별 대표 로그 경로 후보군 자동 탐색 (`SSH.NET`)
구형 OpenSSH(Ubuntu 8.04 등)부터 최신 리눅스 서버까지 호환되며, 실제 존재하는 로그 파일만 식별하여 수집합니다.

| 분류 | 자동 탐색 후보 경로 | 주요 분석 내용 |
|---|---|---|
| **웹 서버 (Apache / Nginx / Tomcat)** | `/var/log/apache2/access.log*`, `/var/log/apache2/error.log*`, `/var/log/httpd/*`, `/var/log/nginx/*`, `/var/log/tomcat*/*` | 접속 URL, HTTP 상태 코드, User-Agent, RCE·SQLi·XSS·LFI·스캐너·웹셸 |
| **인증 · 보안 로그** | `/var/log/auth.log*`, `/var/log/secure*`, `/var/log/audit/audit.log`, `last`, `lastb` | SSH 무차별 대입, `rsh`/`rlogin` 무인증 root 로그인, `sudo` 권한 상승, 계정 변경 |
| **시스템 · 데몬 · 커널 · 메일** | `/var/log/daemon.log*`, `/var/log/syslog*`, `/var/log/messages`, `/var/log/kern.log`, `/var/log/mail.log` | DistCC RCE, TFTP/Telnet/AJP/NFS 공격, 서비스 이상 징후 |
| **FTP 서비스** | `/var/log/vsftpd.log*`, `/var/log/xferlog`, `/var/log/proftpd/proftpd.log*` | vsftpd 2.3.4 백도어 트리거, 익명 로그인, ProFTPD Log4Shell 프로브 |
| **원격 GUI · IRC** | `/root/.vnc/*.log`, `/home/*/.vnc/*.log`, `/etc/unreal/ircd.log` | VNC Root GUI 인증 통과·조작 흔적, UnrealIRCd 백도어 접속 |
| **Samba · DB** | `/var/log/samba/log.*`, `/var/log/postgresql/postgresql*.log*`, `/var/log/mysql/error.log` | SMB 공격 호스트 접근·프로브, PostgreSQL/MySQL 인증 실패 및 스캔 |
| **휘발성 · 지속성 점검** | `ps auxwwf`, `netstat/ss -antup`, `/root/.rhosts`, `/etc/ld.so.preload`, `authorized_keys`, `crontab`, 최근 변경 파일 | 메모리 상주 악성 프로세스, 백도어 포트(6200/4444/1524 등), 지속성 변조 |

### 2. 특정 시점 · 요일 기반 정밀 필터링
- **빠른 기간 프리셋**: `전체`, `1일전~`, `3일전~`, `5일전~`, `7일전~`, `10일전~`, `30일전~`, `특정 N일전 하루`, `직접 지정(달력)`
- **기준 시각 모드 전환**: VM 스냅샷이나 시계 오차가 존재하는 서버에서도 정확히 필터링할 수 있도록 `서버 시각 기준` / `로그 최신 시각 기준` / `로컬 PC 시각 기준` 선택 지원
- **요일 멀티 필터**: `월·화·수·목·금·토·일` 토글 버튼으로 특정 요일 이벤트만 선택 분석
- **분석가 IP 제외**: 포렌식 접속 IP(예: `192.168.133.1`)를 분석 대상에서 제외 가능

### 3. 다중 벡터 보안 위협 탐지 & 확장 가능한 사용자 규칙
- **내장 탐지 엔진**: RCE(Log4Shell, Shellshock, Spring4Shell/Struts OGNL, 명령 주입), SQLi, XSS, 웹셸, 경로 탐색/LFI, 404 디렉터리 스캔, 단시간 대량 요청(Burst), 취약점 스캐너(Nessus/Gobuster/Nmap/Nikto 등), 위험 HTTP 메서드, SSH 브루트포스, `rsh`/`rlogin` 무인증 root 세션, DistCC RCE, VNC 침투, vsftpd/UnrealIRCd 백도어, 메모리 상주 의심 프로세스 및 백도어 소켓 탐지
- **사용자 정의 규칙 (`Rules/custom_rules.json`)**: JSON 정규식 규칙을 추가·수정하고 앱에서 `규칙 다시 적용`으로 즉시 반영 가능

### 4. 통계 분석 탭, 보고서 내보내기 & 편의 기능
- **7개 분석 탭**: `대시보드`, `탐지 결과`, `IP별 분석`, `URL 분석`, `상태 코드`, `시스템 · 휘발성 점검`, `전체 로그`
- **로컬 스냅샷 저장/불러오기**: 수집한 원격 로그와 휘발성 증거를 폴더(`snapshot.json` + `logs/`)로 저장하여 오프라인 재분석 지원
- **보고서 내보내기**: 독립형 **HTML 침해 분석 보고서** 및 **CSV(UTF-8 BOM)** 내보내기
- **화면/폰트 배율 조절**: `Ctrl + 마우스 휠`로 70%~160% 확대/축소, `Ctrl + 휠 클릭` 또는 `Ctrl + 0`으로 100% 초기화

---

## 설치 및 실행

### 방법 1: Releases에서 실행 파일 다운로드 (권장)
1. 본 저장소의 **[Releases](../../releases)** 페이지에서 최신 `LinuxThreatAnalyzer-v1.0.0-win-x64.zip` 파일을 다운로드합니다.
2. 압축을 해제한 뒤 `LinuxThreatAnalyzer.exe`를 실행합니다. (Windows 10/11, [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0) 필요)

### 방법 2: 소스 코드에서 직접 빌드
```powershell
git clone https://github.com/ngnicky-ai/linux-threat-log-analyzer.git
cd linux-threat-log-analyzer
dotnet build -c Release
.\bin\Release\net8.0-windows\LinuxThreatAnalyzer.exe
```

---

## 프로젝트 구조

```text
├── App.xaml / App.xaml.cs               # 전역 WPF 테마, 스타일, 컨버터 등록
├── MainWindow.xaml / MainWindow.xaml.cs # 메인 대시보드, 시점/요일 필터 바, 7개 분석 탭, Ctrl+휠 줌
├── Converters/
│   └── ValueConverters.cs               # 심각도 배지 색상, 상태 색상, 비율 그래프 너비 컨버터
├── Models/
│   ├── CoreModels.cs                    # SSH 접속 옵션, 로그 후보군, 수집 파일 모델
│   └── AnalysisModels.cs                # 통합 로그 엔트리, 위협 그룹, IP/URL/상태코드/휘발성 스냅샷 모델
├── Services/
│   ├── LogPathCatalog.cs                # 배포판별 대표 리눅스 로그 경로 후보군 정의
│   ├── SshForensicCollector.cs          # SSH.NET 원격 수집기 (sudo 지원, 시계 오차·휘발성·지속성 점검)
│   ├── LogParserEngine.cs               # Apache/Nginx/Syslog/Auth/vsftpd/VNC/IRC/Samba/PG/last 멀티 파서
│   ├── ThreatDetectionEngine.cs         # 다중 벡터 위협 탐지, MITRE 매핑, 한국어 해석 및 JSON 커스텀 규칙
│   ├── AnalysisService.cs               # 기간/요일 필터링 및 통계 집계 엔진
│   ├── SnapshotStorageService.cs        # 로컬 스냅샷 저장 및 오프라인 불러오기
│   └── ReportExporter.cs                # HTML 침해 분석 보고서 및 CSV 내보내기
├── Views/
│   └── SshConnectDialog.xaml / .cs      # SSH 연결 테스트, 후보군 선택 및 실시간 수집 진행 창
└── images/                              # 프로그램 실행 화면 캡처
```

---

## 요구 사항
- **OS**: Windows 10 / Windows 11 (x64)
- **Runtime / SDK**: .NET 8.0 Desktop Runtime (빌드 시 .NET 8.0 SDK)
- **주요 패키지**: `SSH.NET (2026.0.1)`

## 주의 사항
본 도구는 인가된 시스템의 보안 점검, 침해사고 대응(DFIR) 및 보안 학습 목적으로 제작되었습니다. 권한이 없는 외부 시스템에 대한 무단 접속 또는 점검에 사용하지 마십시오.
