# 진단 학습용 데이터셋 출처 조사 (2026-11-25)

> 목적: W4 CodeBERT 학습에 필요한 라벨 데이터(500개 이상)를 어디서 구할지 정한다.
> 기준: 찾는 것은 "암호 오용"이 아니라 **양자에 취약한 공개키 암호(RSA, EC, DSA, DH, Ed25519 등) 사용**이다.

## 결론

- **"양자 취약"으로 라벨이 붙은 공개 Java 데이터셋은 없다.** 기존 벤치마크는 ECB 모드, 고정 IV 같은 암호 오용을 기준으로 라벨이 붙어 있어 우리 기준과 다르다.
- 그래서 **GitHub에서 직접 수집해 라벨을 붙이는 것을 주력으로 하고**, 공개 벤치마크는 보조와 시험용으로 쓴다.
- 표본으로 추정하면 GitHub 검색어 4개만으로 허용 라이선스 파일 약 800개를 모을 수 있어 500개 목표는 충분하다(아래 "수집 가능량").

## 1. 라벨 정의

| 항목 | 정의 |
| --- | --- |
| 샘플 단위 | 암호 호출 위치 1건 = 샘플 1건. `docs/benchmark-plan.md`(PR #11) M7의 평가 단위와 같다 |
| 모델 입력 | 그 호출을 감싼 메서드 전체. 호출 한 줄만으로는 알고리즘 값이 어디서 왔는지 알 수 없기 때문이다 |
| `VULNERABLE` | 양자 취약 공개키 암호를 쓴다(RSA, EC/ECDSA/ECDH, DSA, DH, EdDSA/Ed25519, X25519 등). 규칙의 ERROR와 같다 |
| `SAFE` | 암호를 쓰지만 양자 취약이 아니다(AES, SHA-256, ML-KEM, ML-DSA 등), 또는 HYBRID에서 의도적으로 쓴 RSA(`nosemgrep` 표시). 이유 유형을 함께 붙인다(1-1절) |
| `REVIEW` | 알고리즘이 실행 중에 정해져 코드만으로 판단할 수 없다(설정 값, 요청 값). 규칙의 WARNING(`dynamic-crypto-alg`)과 같다 |
| 암호처럼 보이는 코드 | 오탐 측정을 위해 암호 API가 아닌 비슷한 코드(문자열 `"RSA"` 출력, 주석 속 `getInstance("RSA")` 등)도 `SAFE`로 넣는다. 비율은 전체의 20% 안팎 |

`REVIEW`를 따로 둔 이유: 규칙도 이미 WARNING으로 나누고 있어 규칙과 CodeBERT를 같은 기준으로 비교할 수 있다. 취약으로 합치면 "판단 불가"를 맞힌 것인지 알 수 없다.

### 1-1. 판단 기준 (라벨할 때)

라벨하는 사람(Claude 포함)이 같은 답을 내도록 정한 기준이다(2026-12-01). 라벨하다가 같은 유형의 애매한 경우가 또 나오면 여기에 더한다.

**판단 대상**은 노란 줄(후보 줄)의 그 API 한 건이다. 한 줄에 호출이 둘이면 화면 위에 적힌 API만 본다. 메서드의 나머지 코드는 알고리즘 값이 어디서 왔는지 볼 때만 쓴다.

**순서대로 묻는다**

1. **후보가 잘못 뽑혔나?** 코드가 잘려 판단할 수 없음, Java가 아니거나 자동 생성된 덩어리, 암호 라이브러리 구현 코드의 사본 → `EXCLUDE`(이유 필수)
   - 사본에는 다른 프로젝트에 넣은 라이브러리 소스(패키지 이름만 바꾼 JDK·Bouncy Castle 클래스)와 라이브러리 저장소를 통째로 옮긴 미러(AOSP `external/tink`, `ep-infosec/50_google_tink`)가 모두 든다. 사본이면 그 줄이 주석이어도 1단계에서 끝난다. 라이브러리 원본 저장소(`tink-crypto/tink-java`)는 사본이 아니므로 같은 기준으로 라벨한다(2026-12-05)
2. **이 줄이 암호 기능을 쓰나?** 아니면 → `SAFE`
   - 문자열 비교(`"EC".equals(type)`), 출력·로그·예외 메시지, 주석, `switch`의 `case "RSA":` 같은 분기 이름
   - **값만 정하는 줄**: 상수 정의(`static final String ALG = "RSA";`), 변수 대입(`alg = "EC";`), `return "SHA256withRSA";`, 배열·맵·설정에 넣기. 그 값을 실제로 쓰는 암호 API 줄이 따로 후보라서, 여기까지 취약으로 세면 한 번 쓴 것을 두 번 세게 된다
   - 예외: 값이 **이 파일 안에서 암호 API로 들어가는데 받는 줄(`getInstance(algorithm)`)이 `REVIEW`라서 거기서 셀 수 없으면**, 값이 들어가는 곳을 5단계로 판단한다. 받는 줄이 `REVIEW`가 되는 것은 알고리즘이 메서드 인자·생성자·필드를 거치거나, 지역 변수에 실행 중 값이 섞일 때다. 들어가는 곳에서 세지 않으면 취약한 사용을 놓친다(2026-12-02 넓힘)
     - 문자열을 넘기는 호출: `signLocal("SHA256withECDSA")` → `Signature.getInstance(algorithm)`
     - 상수 이름으로 넘기면 그 상수를 정한 줄: `ALG = "Ed448"` → `new Sig(ALG)`(private 생성자) → 필드 → `Signature.getInstance(algorithm)`
     - 필드 초기값: `private String alg = "RSA/ECB/OAEP…"`(setter가 있어 쓰는 줄은 `REVIEW`)
     - enum 상수 줄: `RS256("RS256", "SHA256withRSA")` → `Signature.getInstance(algo.getSignAlgorithm())`
     - 실행 중 값이 섞인 지역 변수: `case "EC" -> "SHA256withECDSA"; default -> key.getAlgorithm();` → `Signature.getInstance(alg)`
     - private final 필드에 생성자 분기로 넣는 줄: `if (RSA 키) algorithm = "SHA256withRSA"; else if (EC 키) algorithm = "SHA256withECDSA";` → `Signature.getInstance(signer.algorithm)`. 분기마다 그 줄에서 센다(2026-12-05)
     - 애너테이션으로 필드에 넣는 값: JMH `@Param({"Ed25519", "Ed448"}) private String algorithm;` → `KeyPairGenerator.getInstance(algorithm)`(2026-12-05)
     - public static이고 final이 아닌 필드의 초기값: `public static String ecStr = "EC";` → `KeyPairGenerator.getInstance(ecStr)`. 다른 파일에서 바꿀 수 있어 쓰는 줄은 `REVIEW`(2026-12-05)
     - private이 아니고 final이 아닌 인스턴스 필드(package-private 등)의 초기값도 같다: `String ALGO = "AES/GCM/NoPadding";` → `Cipher.getInstance(ALGO)`. 같은 패키지의 다른 파일에서 바꿀 수 있어 쓰는 줄은 `REVIEW`(2026-12-05)
     - 쓰는 줄에서 이미 셀 수 있으면(같은 파일 상수·지역 변수·같은 파일 메서드의 반환값을 바로 씀) 값 줄은 `SAFE`다. 한 번 쓴 것을 두 번 세지 않는다
   - 값만 정하는 줄을 `SAFE`로 둘 때는 그 값을 쓰는 줄이 후보에 있는지 확인한다. 2026-12-02 처음 50개의 값 줄 17개를 확인했다: 9개는 같은 파일에서 쓰는 줄이 모두 후보에 있었고, 6개는 다른 파일에서 쓰고, 1개는 후보 API 밖(AWS KMS 서명)에서 쓰고, 1개는 암호 기능에 쓰지 않았다(암호 스위트 이름 분석). 다른 파일과 후보 API 밖은 아래 "세지 못하는 경우"
3. **이 API가 공개키 암호를 쓸 수 있나?** `MessageDigest`(해시), `Mac`, `KeyGenerator`, `SecretKeyFactory`(대칭키)는 어떤 알고리즘을 넣어도 공개키 암호가 아니므로, 알고리즘이 인자로 와도 → `SAFE`
4. **알고리즘이 이 파일 안에서 정해지나?** 문자열 그대로 쓴 값, 같은 파일의 상수·지역 변수까지만 따라간다. 아래처럼 파일 밖에서 정해지면 → `REVIEW`
   - 메서드 인자, 필드에 생성자·빌더로 넣은 값, 설정값, 요청값, 다른 파일의 상수(`Constants.ALG`), 실행 중 객체에서 꺼낸 값(`key.getAlgorithm()`)
   - 다른 파일의 상수는 변수 이름이나 주변 코드로 짐작이 가도(`rsaCipher`) `REVIEW`다. 짐작은 메모에 적는다
   - 범위를 "이 파일"로 고정해야 사람마다 라벨이 흔들리지 않는다. 규칙(Semgrep)도 파일 하나만 본다
   - 단, Java·Android 같은 표준 라이브러리의 상수는 값이 정해져 있으므로 그 값으로 본다(Android `KeyProperties.KEY_ALGORITHM_EC`는 `"EC"`, JavaCard `KeyAgreement.ALG_EC_SVDP_DH_PLAIN`은 EC Diffie-Hellman)
   - 단, 인자·객체를 거쳐 와도 **들어올 수 있는 값이 이 파일 안에서 모두 정해지면** 그 값으로 5단계를 판단한다(2026-12-05). 값이 들어가는 줄이 후보면 2단계 예외대로 거기서 세고, 그런 후보가 없을 때만 받는 줄에서 센다. 한 번 쓴 것은 한 번만 센다
     - 인자 타입이 같은 파일 enum이고 `toString`을 바꾸지 않아 상수 이름이 곧 알고리즘일 때: `enum Algorithm { SHA1withDSA, SHA256withRSA, … }` → `Signature.getInstance(algorithm.toString())`. enum 상수는 문자열이 아니라 후보가 없으므로 받는 줄에서 센다
     - 같은 메서드에서 정해진 이름으로 만든 객체의 `getAlgorithm()`: `keyFactory = KeyFactory.getInstance(KEY_ALGORITHM)`(같은 파일 상수 `"RSA"`) → `Cipher.getInstance(keyFactory.getAlgorithm())`는 `"RSA"`다. 인자로 받은 키·객체의 `getAlgorithm()`은 그대로 `REVIEW`
     - 값 중 하나라도 파일 밖에서 바뀔 수 있으면(private이 아니고 final이 아닌 필드, setter가 있는 필드) 받는 줄은 `REVIEW`
5. **그 알고리즘이 양자 취약 공개키 암호인가?** 맞으면 → `VULNERABLE`, 아니면 → `SAFE`
   - 가능한 값이 코드에 다 보이고 그중 하나라도 취약하면(`useRsa ? "RSA" : "AES"`) `VULNERABLE`. 그 코드가 RSA를 쓸 수 있기 때문이다
   - 줄의 후보 종류가 `literal`이어도, 그 줄이 암호 라이브러리(JCA, Bouncy Castle, Tink 등)의 기능에 취약 알고리즘을 넘기면(`AlgorithmParameters.getInstance("EC")`, `new JcaContentSignerBuilder("SHA256withRSA")`) `VULNERABLE`. 프로젝트 자체 클래스(다른 파일)에 넘기면 값만 정한 것으로 본다
   - JDK 내부 암호 기능을 리플렉션으로 부르며 넘기는 것도 같다(`AlgorithmId.get("SHA256withRSA")`로 인증서 서명 알고리즘을 정함, `new CertAndKeyGen("RSA", "SHA256withRSA")`)(2026-12-05)
   - `NamedParameterSpec("Ed25519")`, `ECGenParameterSpec("secp256r1")` 같은 파라미터 객체에 이름을 담는 줄은 값만 정한 것이다. 그 객체를 쓰는 `KeyFactory`·`KeyPairGenerator` 줄에서 센다

| 라벨 | 알고리즘 이름 예 |
| --- | --- |
| `VULNERABLE` | `RSA`, `RSA/ECB/PKCS1Padding`, `SHA256withRSA`, `EC`, `ECDSA`, `SHA256withECDSA`, `ECDH`, `DSA`, `SHA1withDSA`, `DSS`(SHA1withDSA의 다른 이름), `DH`, `ECCDH`·`ECCDHUwithSHA256CKDF`(Bouncy Castle EC 키 합의), `DiffieHellman`, `EdDSA`, `Ed25519`, `Ed448`, `X25519`, `X448`, `XDH`, Bouncy Castle `RSAEngine`·`ECDSASigner` 등 |
| `SAFE` | `AES`, `ChaCha20`, `DESede`, `SHA-256`, `HmacSHA256`, `PBKDF2WithHmacSHA256`, `ML-KEM`, `ML-DSA`, **`MD5`, `SHA-1`, `DES`**, HYBRID에서 의도적으로 쓴 RSA(`nosemgrep` 표시) |

`MD5`, `SHA-1`, `DES`는 약한 알고리즘이지만 양자 컴퓨터 때문에 생긴 문제가 아니므로 `SAFE`다. 이 데이터셋의 기준은 양자 취약 여부 하나뿐이다.

**SAFE 이유 유형**(라벨 파일의 `safe_reason`, 2026-12-02 추가). `SAFE`에는 반드시 하나를 붙이고 다른 라벨에는 붙이지 않는다. 오탐을 유형별로 나눠 보기 위한 것이다.

| 값 | 화면 | 해당 |
| --- | --- | --- |
| `algorithm` | 안전 알고리즘 | 3단계(해시·MAC·대칭키 API), 5단계에서 안전한 알고리즘(AES 등) |
| `value` | 값만 정함 | 2단계의 상수 정의·대입·`return`·배열·맵 |
| `comment` | 주석 | 2단계의 주석 속 코드 |
| `not_crypto` | 암호 기능 아님 | 2단계의 비교·출력·로그·예외 메시지·`case` 이름 |

**세지 못하는 경우**(이 데이터셋의 한계. 규칙도 파일 하나와 같은 API만 보므로 규칙·CodeBERT 비교는 공정하다)
- 값이 다른 파일로 넘어가 쓰이면 이 파일만으로는 확인할 수 없다. 값 줄은 `SAFE`(값만 정함)로 두고, 쓰는 파일이 수집됐으면 그 줄이 `REVIEW`(인자·다른 파일 상수)로 잡힌다
- 후보 API(9절) 밖의 암호 기능, 예를 들어 Bouncy Castle 고수준 API(`JcaContentSignerBuilder`)나 클라우드 KMS 서명은 후보로 뽑지 않는다. 그 줄에 알고리즘 이름을 직접 쓰면 `literal` 후보로 잡혀 5단계로 판단하지만, 변수로 넘기면 세지 못한다. 2026-12-02 학습 세트 라벨 중 설정 기본값이나 `return` 값이 `JcaContentSignerBuilder`로만 들어가는 경우가 이에 해당했다(값 줄은 `SAFE`)
- JDK `keytool` 같은 암호 도구를 실행하며 알고리즘을 넘기는 줄(`keytool("-keyalg", "EC", …)`)은 암호 기능에 넘기는 것으로 보고 5단계로 판단한다(2026-12-02)

**시험·벤치마크·예제 코드**(2026-12-02 정함): 빼지 않고 같은 기준으로 라벨한다. `EXCLUDE`는 후보가 잘못 뽑힌 경우(1단계)에만 쓴다.
- 판단 질문("이 줄이 양자 취약 공개키 암호를 쓰는가")은 코드를 쓴 목적과 상관없이 답이 정해진다
- 진단 도구가 검사할 실제 저장소에도 예제·벤치마크·시험 코드가 들어 있다. 빼면 그런 코드에서 규칙과 모델이 어떻게 하는지 알 수 없다
- 대신 한 저장소가 쏠리지 않게 라벨 순서에서 저장소당 3개씩만 먼저 나오게 했다(9절). Semgrep이 건너뛰는 `test`·`tests` 폴더는 처음부터 받지 않는다(9절)
- 저장소 이름이나 경로에 test·bench·example·sample·demo·wycheproof·llm이 든 후보(대소문자 무시)는 학습 610개(22%), 시험 225개(37%)다(2026-12-19 지금 분할로 다시 셈. 2026-12-02에는 학습 637개로 적었음)

애매하면 메모에 이유를 적는다.

**목표 수량**(`docs/benchmark-plan.md` 3-5절 기준)
- 중복을 뺀 고유 샘플 500건 이상, 라벨 종류(`VULNERABLE`, `SAFE`, `REVIEW`)별 150건 이상
- `REVIEW`는 공개 벤치마크를 모두 합쳐도 서로 다른 코드가 43개뿐이다(2절). GitHub 수집으로 150건을 못 채우면 채운 수와 이유를 그대로 보고한다
  - 라벨 순서대로 450개를 라벨했을 때 `REVIEW`는 23개(5%)뿐이었다. 그래서 학습 세트 4번째 200개(3묶음)는 **규칙 결과가 `REVIEW`인 학습 후보만** 라벨 순서대로 골랐다(남은 335개 중 앞 200개, 2026-12-05). 학습 데이터가 규칙 결과 쪽으로 치우치지만, 시험 세트는 고르지 않았으므로 평가에는 영향이 없다
- 라벨 담당(2026-11-30에 바꾸고 2026-12-02에 구체화함. 처음에는 모두 사람이 라벨하기로 했다). 방법은 1-2절
  - **학습 세트**: Claude가 1-1절 기준으로 라벨과 이유를 붙이고, 사람이 표본을 검수한다
  - **시험 세트**: 사람이 규칙 결과와 Claude 라벨을 보지 않고 100~200개를 라벨한다. 그중 약 100개는 다른 팀원이 따로 라벨해 불일치를 확인한다. 시험 세트는 점수를 매기는 기준이라 사람이 정한다
  - **일치율**: 사람의 시험 세트 라벨과, 같은 항목에 Claude가 사람 라벨을 보지 않고 붙인 라벨을 비교한다. Claude의 시험 세트 라벨은 일치율에만 쓰고 최종 라벨·학습·규칙 수정에는 쓰지 않는다. Claude가 이때 시험 세트 코드를 보게 되므로, 그 뒤 Claude가 규칙을 고칠 때는 시험 세트 항목을 근거로 삼지 않는다

### 1-2. 라벨 방법과 기록

**학습 세트: AI 라벨과 표본 검수**
1. Claude가 라벨 순서대로 200개씩 라벨한다. 이유는 메모에, `SAFE`는 이유 유형도 적는다
2. 묶음마다 `dataset.py review claude`로 검수 표본을 뽑는다. `REVIEW`·`EXCLUDE`로 둔 것과 규칙 결과와 다르게 라벨한 것은 모두 넣고, 나머지(라벨과 규칙이 같은 것)에서 15%(200개당 30개)를 무작위로 뽑는다. 무작위 표본은 라벨과 규칙이 같이 틀린 경우를 잡기 위한 것이다. 시드는 라벨한 사람과 묶음 번호라 언제 뽑아도 같다
   - 예외(2026-12-05): 규칙 결과가 `REVIEW`인 후보만 고른 묶음(3묶음)은 라벨과 규칙이 같은 것이 거의 모두 `REVIEW`라 위 방법이면 전부 뽑힌다. 그래서 이 묶음은 `EXCLUDE`와 규칙과 다른 것은 모두, `REVIEW`는 묶음 크기의 15%(200개당 30개)만 무작위로 뽑았다(시드는 라벨한 사람·묶음 번호·`review`)
3. 사람이 표본을 보고 결과를 `labels/review-claude.csv`의 `result`에 적는다(`agree`, `changed`). 고친 라벨은 `labels/resolved.csv`에 적고, 같은 유형의 다른 라벨도 다시 본다. 기준이 바뀌면 1-1절에 더한다

**시험 세트: 사람이 블라인드로**
1. 사람이 라벨 화면에서 시험 세트를 골라 순서대로 100~200개를 라벨한다. 화면은 규칙 결과를 보내지 않고, Claude 라벨 파일은 열지 않는다
2. 다른 팀원이 그중 약 100개를 따로 라벨한다. 다르면 합의해 `labels/resolved.csv`에 적는다
3. 그 뒤 Claude가 사람이 라벨한 항목만, 사람 라벨을 보지 않고 라벨한다
4. `dataset.py agree <사람> claude --split test`로 일치율과 Cohen's kappa를 잰다

**일치율 관문**
- 일치율 90% 이상이면 Claude의 학습 세트 라벨을 쓴다. kappa도 함께 적고 0.8 이상을 목표로 한다
- 미만이면 불일치 항목을 같이 보고 1-1절 기준을 고친다. Claude가 학습 세트 라벨을 새 기준으로 다시 보고, 아직 아무도 보지 않은 시험 세트 항목으로 다시 잰다. 불일치를 확인한 항목으로 다시 재면 답을 알고 맞히는 셈이라 일치율이 부풀려진다

**최종 라벨**: `dataset.py finalize --train claude --test <사람> <팀원>`. 학습 세트는 Claude 라벨만, 시험 세트는 사람 라벨만 쓰고, `labels/resolved.csv`에 있으면 그것을 쓴다.
- `labels/resolved.csv`의 열은 `id`, `label`, `safe_reason`(`SAFE`일 때만), `note`다. 한 항목에 한 줄이다
- 담당끼리 라벨이 다른 것(`agree`의 `disagreements`)과, 둘 다 `SAFE`인데 이유 유형이 다른 것(`agree`의 `safe_reason_disagreements`)은 여기에 합의한 값을 적어야 `finalize`에 들어간다. 적기 전에는 `pending`으로 센다. 이유 유형이 다른 것은 일치율 관문에서는 일치로 센다

**일치율 기록**

| 날짜 | 비교 | 세트 | 항목 수 | 일치율 | kappa | 결과 |
| --- | --- | --- | --- | --- | --- | --- |
| | | | | | | 시험 세트 라벨 후 적는다 |

**표본 검수 기록**

| 묶음 | 라벨 수 | 검수 수 | 고친 수 | 비고 |
| --- | --- | --- | --- | --- |
| 0 | 6 | 6(지정) | 0 | 2026-12-02. 처음 50개 중 기준을 새로 정하며 판단한 6개만 봄(무작위 아님). 나머지 44개는 1묶음에 들어간다 |
| 1 | 244 | 115(EXCLUDE 11, REVIEW 10, 규칙과 다름 57, 무작위 37) | | 2026-12-02. 처음 50개 중 남은 44개 + 학습 세트 200개. 2026-12-05 검수 전에 Claude가 Tink 사본 2개를 EXCLUDE로 고치고 같은 시드로 표본을 다시 뽑음(무작위 37개 중 7개만 겹침). 검수 전 |
| 2 | 200 | 60(EXCLUDE 1, REVIEW 12, 규칙과 다름 17, 무작위 30) | | 2026-12-04. 학습 세트 다음 200개(학습 세트 라벨 순서 250~449번째). 2026-12-05 검수 전에 Claude가 REVIEW 2개를 VULNERABLE로 고치고 다시 뽑음(무작위 30개는 같음). 검수 전 |
| 3 | 200 | 73(EXCLUDE 2, REVIEW 157 중 무작위 30, 규칙과 다름 41) | | 2026-12-05. 규칙 결과가 `REVIEW`인 학습 후보만 고름(1절 목표 수량). `REVIEW`는 표본만 봄(1-2절 2번 예외). 검수 전 |

## 2. 후보별 확인 결과

각 후보를 받아 우리 Semgrep 규칙(`tools/diagnosis/rules/`)으로 돌렸다. 라이선스는 GitHub API로 확인했다. 괄호 안은 확인한 커밋이다.

| 후보 | 라이선스 | 규모 | 우리 규칙 결과 | 용도 |
| --- | --- | --- | --- | --- |
| [CryptoAPI-Bench](https://github.com/CryptoAPI-Bench/CryptoAPI-Bench) (`e6b6b50`) | MIT | Java 파일 203개 | RSA 17건(파일 6개), 동적 알고리즘 32건(파일 32개) | **숨긴 시험 세트.** 학습에 넣지 않는다 |
| [CamBench](https://github.com/CROSSINGTUD/CamBench) Cap (`3c5aeb7`) | Apache-2.0 | Java 파일 623개(합성) | RSA 200건(파일 100개), 동적 알고리즘 144건(파일 131개) | 보조. 중복이 심하다(아래) |
| CamBench Real (`3c5aeb7`) | Apache-2.0 | 실제 프로젝트 20개, 라벨 34개 | 공개키 암호 사용이 거의 없음 | 사용 안 함 |
| [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) v1.2 (`10dfcc5`) | **GPL-2.0** | 시험 2,740개 중 암호 246개(취약 130 / 정상 116), 해시 236개 | RSA 2건, 동적 알고리즘 60건 | `SAFE` 예시와 `REVIEW` 예시. **GPL이므로 코드를 저장소에 복사하지 않는다** |
| [The Stack v2](https://huggingface.co/datasets/bigcode/the-stack-v2) | 파일마다 원래 라이선스 | 대량 | 확인 안 함 | 이용 동의가 필요하고 파일별 라이선스를 지켜야 해서 보류 |

중복 확인(탐지된 코드 줄을 공백·변수 이름만 정리해 비교):

| 후보 | 규칙 | 탐지 | 서로 다른 코드 줄 |
| --- | --- | --- | --- |
| CamBench Cap | RSA | 200건 | 3개 |
| CamBench Cap | 동적 알고리즘 | 144건 | 37개 |
| CryptoAPI-Bench | RSA | 17건 | 2개 |
| CryptoAPI-Bench | 동적 알고리즘 | 32건 | 5개 |
| OWASP Benchmark | 동적 알고리즘 | 60건 | 1개 |

- **모든 후보에서 EC, DSA, DH, Ed25519 탐지는 0건이었다.** RSA 외의 양자 취약 암호 예시는 직접 수집해야 한다.
- 공개 벤치마크는 같은 줄이 반복되는 합성 코드라 학습 데이터로서 다양성이 낮다. 메서드 문맥은 조금씩 다르므로 일부만 보조로 쓴다.

## 3. 수집 가능량 (GitHub)

코드 검색 결과 수(`<검색어> language:java`, 2026-11-25):

| 검색어 | 결과 수 | 표본 20개 중 실제 사용 |
| --- | --- | --- |
| `KeyPairGenerator getInstance RSA` | 54,528 | 18 |
| `KeyPairGenerator getInstance EC` | 73,344 | 8 |
| `KeyPairGenerator getInstance DSA` | 21,856 | 12 |
| `KeyAgreement getInstance ECDH` | 4,928 | 9 |
| `KeyAgreement getInstance DH` | 11,760 | 측정 안 함 |
| `Signature getInstance SHA256withRSA` | 25,824 | 측정 안 함 |
| `Signature getInstance SHA256withECDSA` | 9,904 | 측정 안 함 |
| `KeyPairGenerator getInstance Ed25519` | 3,548 | 측정 안 함 |

- "실제 사용"은 문자열 그대로 `getInstance("EC")`처럼 쓴 경우만 셌다. 상수나 변수로 넘긴 경우는 빠졌으므로 실제 비율은 이보다 높다.
- 라이선스: EC·ECDH 표본의 저장소 32개 중 허용 라이선스(MIT, Apache-2.0, BSD)는 11개(약 34%), 라이선스 없음 13개, GPL 계열 5개였다.
- 추정: 검색어 하나당 최대 1,000개 × 실제 사용 비율 × 34%로 계산하면 RSA 약 300, EC 약 140, DSA 약 200, ECDH 약 150, **합계 약 800개 파일**이다. 표본이 작아 대략값이다.

## 4. 수집 방법

1. **저장소 찾기**: `gh search repos --language=java --license=mit --license=apache-2.0 --stars=">100" <검색어>`
   - 검색어는 **하나씩** 넣는다. `"jwt OR signature"`처럼 묶으면 `gh`가 따옴표로 감싸 문장으로 검색하므로 결과가 0개다.
   - 라이선스를 여러 개 넣으면 "둘 중 하나"로 동작한다(MIT 4,369개 + Apache 1,213개 = 둘 다 5,582개, 검색어 `jwt`).
2. **코드로 찾기**: `gh api -X GET search/code -f q='<검색어> language:java'`
   - 1분에 10번, 검색어 하나당 최대 1,000개까지 받을 수 있다.
   - `. ( ) "` 같은 기호는 무시되어 상관없는 결과가 섞인다. 기본 브랜치만 검색되고 384KB를 넘는 파일은 빠진다.
   - 결과에 라이선스 정보가 없으므로 저장소마다 따로 확인한다. 허용 라이선스(MIT, Apache-2.0, BSD)만 쓴다.
3. **받기**: 커밋을 고정해서 받는다(`git fetch --depth 1 origin <커밋>`). 언제 받아도 같은 코드가 나온다.
4. **후보 뽑기**: 규칙과 상관없이 넓게 뽑는다(9절). 처음에는 "우리 Semgrep 규칙으로 걸러낸다"로 정했지만, 그러면 규칙이 놓친 코드가 데이터에 들어오지 않아 규칙의 재현율을 잴 수 없고 W4의 규칙·CodeBERT 비교가 규칙 쪽으로 기운다. 그래서 바꿨다(2026-11-28).
5. **라벨링**: 담당은 1절 "라벨 담당"과 같다. 시험 세트는 규칙 결과를 가리고 라벨한다(규칙 결과를 보면 그대로 따라가기 쉬워 규칙 점수가 부풀려진다). 학습 세트만 규칙 결과를 참고로 보여 주고, 규칙과 다르게 라벨하면 이유를 메모에 남긴다.

## 5. 저장 원칙

- 저장소에는 **라벨 파일(CSV)과 다운로드 스크립트만** 둔다([GIT_WORKFLOW.md](../../../GIT_WORKFLOW.md) 9절).
- 라벨 파일에는 `저장소 주소, 커밋, 파일 경로, 호출 줄, 라벨, 라이선스`만 적고, 코드는 스크립트가 받아 온다.
- 받은 코드는 `tools/diagnosis/data/raw/`에만 둔다. 이 폴더는 이미 `.gitignore`에 들어 있어 Git에 올라가지 않는다.
- 원래 저장소가 삭제되면 다시 받을 수 없으므로 라벨 파일에 저장소 정보를 남긴다.

## 6. 학습·시험 분리

- 숨긴 시험 세트는 고유 샘플 50건 이상으로 한다. 규칙 작성과 모델 학습에 쓰지 않고, W4 판정과 W11 최종 평가 때만 연다.
- CryptoAPI-Bench는 숨긴 시험 세트로만 쓰고 학습에 넣지 않는다. 중복을 빼면 탐지된 코드가 7개뿐이라 이것만으로는 50건이 안 되므로 GitHub 수집분과 합친다.
- GitHub 수집분도 일부(20% 안팎)를 저장소 단위로 떼어 시험 세트로 둔다. 같은 저장소의 코드가 학습과 시험에 나뉘어 들어가지 않게 한다.
- 포크와 복사본이 많으므로, 공백을 정리한 메서드 내용이 같으면 하나만 남기고, 시험 세트와 같은 코드는 학습에서 뺀다.
- 포크가 아닌 복사본(Tomcat·JDK 소스 사본, wycheproof 사본 등)은 버전이 달라 메서드 중복 제거에 걸리지 않는다. 그래서 **같은 원본 파일을 가진 저장소를 묶어 같은 쪽에 넣는다**(2026-12-02).
  - 묶는 조건: 내용이 같은 파일이 있거나, 이름이 같은 파일에서 짧은 쪽 줄(공백을 빼고 9자 이상)의 50% 이상이 같다(5줄 이상)
  - 묶음에 고정 분할(CryptoAPI-Bench는 시험)이 있으면 그쪽으로, 없으면 하나라도 학습이면 모두 학습으로 둔다. 사람이 이미 본 학습 쪽 코드가 시험 세트로 옮겨 가지 않게 하기 위해서다
  - 결과: 묶음 70개, 분할이 바뀐 저장소 61개(후보가 있는 28개는 모두 시험→학습). 후보는 학습 2,736개·시험 610개, 저장소는 학습 516개·시험 105개가 됐다. 바꾼 뒤 학습·시험 사이에 내용이 같은 파일과 50% 이상 겹치는 같은 이름 파일은 없다

## 7. 일정

| 주차 | 할 일 |
| --- | --- |
| W1 | 출처 조사(이 문서) |
| W2 | 수집 스크립트, 1차 수집 |
| W3 | 라벨링(고유 500건 이상, 시험 세트 100~200건은 사람이 블라인드로 라벨하고 그중 약 100건은 두 사람이 교차 확인), 학습·시험 분리 |
| W4 | CodeBERT 1차 학습, 숨긴 시험 세트에서 규칙과 비교 → AI 판정 관문 |

## 8. 결과 재현

```bash
# 후보 받기 (저장소 밖 임시 폴더에서)
git clone --depth 1 https://github.com/CryptoAPI-Bench/CryptoAPI-Bench.git
git clone --depth 1 https://github.com/CROSSINGTUD/CamBench.git
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git

# 우리 규칙으로 탐지 수 세기
semgrep --config tools/diagnosis/rules/ --metrics=off --json <받은 폴더>

# OWASP 암호 시험 수 (취약/정상)
awk -F, '$2=="crypto"{c[$3]++} END{for(k in c) print k, c[k]}' BenchmarkJava/expectedresults-1.2.csv

# 코드 검색 결과 수
gh api -X GET search/code -f q='KeyAgreement getInstance ECDH language:java' --jq .total_count
```

검색 결과 수는 GitHub 색인이 바뀌면 달라진다.

## 9. 라벨링 도구 (`tools/diagnosis/dataset.py`)

Python 3.10 이상 표준 라이브러리만 쓴다. 수집에는 `gh` 로그인, 규칙 참고에는 Semgrep 1.186.0이 필요하다.

```bash
python3 tools/diagnosis/dataset.py collect             # GitHub에서 받기(검색 제한 때문에 15분 안팎)
python3 tools/diagnosis/dataset.py fetch               # 올린 sources.csv·files.csv대로 같은 커밋의 파일만 다시 받기
python3 tools/diagnosis/dataset.py extract             # 후보 뽑기, 학습·시험 나누기
python3 tools/diagnosis/dataset.py label --labeler B   # 라벨 화면 http://127.0.0.1:8765
python3 tools/diagnosis/dataset.py review claude       # 학습 세트 검수 표본 뽑기(1-2절)
python3 tools/diagnosis/dataset.py agree B claude --split test         # 일치율, Cohen's kappa, 불일치 목록
python3 tools/diagnosis/dataset.py finalize --train claude --test B C  # 최종 라벨 datasets/labels.csv
```

| 단계 | 하는 일 | 결과(저장소에 올림) | 결과(올리지 않음, `data/raw/`) |
| --- | --- | --- | --- |
| collect | 코드 검색 → 허용 라이선스·포크 아님 확인(GraphQL) → 기본 브랜치 커밋 고정 → 그 커밋의 파일만 받기. 저장소당 10개까지. CryptoAPI-Bench(`e6b6b50`)는 시험 세트로 함께 받음 | `sources.csv`, `files.csv` | 받은 `.java` |
| extract | 후보 뽑기, 메서드 잘라내기, 중복 제거, 저장소 단위 분할(시험 20%, 같은 원본 파일을 가진 저장소는 한쪽으로. 6절), 학습 세트의 규칙 참고 | `candidates.csv`(위치와 분할만) | `_work/snippets.jsonl`, `_work/rules.json` |
| label | 메서드를 보고 VULNERABLE / SAFE(이유 유형) / REVIEW / EXCLUDE(이유 필수) 고르기. 키보드 1 VULNERABLE, 2·4·5·6 SAFE(안전 알고리즘·값만 정함·주석·암호 기능 아님), 3 REVIEW, 0 EXCLUDE | `labels/<라벨한 사람>.csv` | |
| review | 아직 검수 묶음에 들지 않은 학습 세트 라벨을 다음 묶음으로 삼아 검수 표본 뽑기(1-2절) | `labels/review-<라벨한 사람>.csv` | `_work/review-<라벨한 사람>-<묶음>.md` |
| agree, finalize | 두 라벨 비교(`--split`으로 한쪽 세트만). 최종 라벨은 세트별 담당 라벨만 쓰고, 담당끼리 다르거나 검수로 고친 것은 `labels/resolved.csv`를 따름 | `labels.csv` | |

**다른 사람이 같은 후보로 라벨할 때**(시험 세트 교차 라벨 등): `collect`는 검색을 새로 해서 결과가 달라지고 `sources.csv`·`files.csv`를 덮어쓰므로 쓰지 않는다. `fetch`로 올린 목록의 파일만 같은 커밋에서 받고(로그인 필요 없음), `extract --no-rules`로 메서드 코드를 만든 뒤 `label --labeler <이름>`으로 라벨한다. `extract`가 다시 쓰는 `candidates.csv`는 올리지 않는다. 시험 세트는 다른 사람의 라벨 파일을 열지 않고 라벨한다.
- 2026-12-19 확인: 1,288개 중 14개 파일(저장소 11개)은 원래 저장소가 지워지거나 비공개가 되어 받을 수 없다(받은 1,274개는 blob 해시가 모두 같음). 그래서 다시 만든 후보는 34개(학습 26, 시험 8, 그중 Claude 라벨 9개)가 빠지고, 같은 메서드의 다른 사본 4개가 대신 남아 id가 새로 생기며, 중복 수(`duplicates`) 6개가 달라진다. 분할이 바뀐 후보는 없다. `agree`는 두 사람이 모두 라벨한 항목만 비교하므로 교차 확인에는 문제없다

**후보(호출 위치 1건 = 1건)**
- `call`: `KeyPairGenerator`, `KeyFactory`, `Signature`, `Cipher`, `KeyAgreement`(규칙이 보는 API)와 `KeyGenerator`, `Mac`, `MessageDigest`, `SecretKeyFactory`(비교용 안전 API)의 `getInstance`
- `bc`: Bouncy Castle 저수준 클래스 생성(`new RSAEngine()`, `new ECDSASigner()` 등)
- `literal`: 호출 인자가 아닌 곳의 알고리즘 이름 문자열(`"RSA"` 등), `comment`: 주석 속 `getInstance(...)`. 암호처럼 보이는 코드(1절)
- 모델 입력과 화면에 보이는 코드는 그 호출을 감싼 메서드 전체다(없으면 static 블록, 그것도 없으면 그 문장)

**규칙과 같은 범위로 맞춘 것**
- Semgrep은 `test`, `tests`, `vendor`, `build`, `dist`, `node_modules` 폴더를 기본으로 건너뛴다(1.186.0에서 확인). 이 폴더의 파일은 받지 않는다. 규칙이 보지 않는 곳을 후보에 넣으면 규칙이 놓친 것처럼 세어진다
- `data/raw/`는 `.gitignore`에 있어 저장소 안에서 그대로 검사하면 Semgrep이 파일을 하나도 보지 않는다(확인함). 규칙 결과를 낼 때는 저장소 밖 임시 폴더에 복사해서 검사한다. W4 평가 때도 같다

**라벨 화면**
- 학습 세트는 규칙 결과(VULNERABLE, REVIEW, SUPPRESSED, 결과 없음)를 참고로 보여 준다. 시험 세트는 서버가 규칙 결과를 아예 보내지 않는다
- 라벨 순서는 종류·API·인자 형태별 묶음을 돌아가며 섞는다. 앞쪽 몇백 개만 라벨해도 여러 경우가 고르게 들어간다
- 한 저장소는 모든 저장소가 3개씩 나온 뒤에야 다음 3개가 나온다. 후보가 많은 저장소(wycheproof 등)가 앞쪽을 차지하지 않게 하기 위해서다(2026-12-02. 바꾸기 전에는 시험 세트 앞 200개 중 한 저장소가 27개였다)
- `127.0.0.1`에서만 열리고, 다른 사이트가 브라우저를 통해 라벨을 바꾸지 못하도록 Host와 Origin을 확인한다

**시험**: `tools/diagnosis/run-tests.sh`에 포함(`labeling/tests`). 네트워크 없이 돈다.

## 참고

- [CryptoAPI-Bench 논문 (IEEE SecDev 2019)](https://yaogroup.cs.vt.edu/papers/IEEE_SecDev19_CryptoAPI-Bench.pdf)
- [CamBench (arXiv 2204.06447)](https://arxiv.org/pdf/2204.06447)
- [OWASP Benchmark](https://owasp.org/index.php/Benchmark)
- [GitHub REST API – Search](https://docs.github.com/en/rest/search/search)
- [Searching code (legacy)](https://docs.github.com/en/search-github/searching-on-github/searching-code)
