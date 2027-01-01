"""Java 원본에서 라벨 후보(암호 호출 위치)를 찾고, 그 호출을 감싼 메서드를 잘라낸다.

규칙(Semgrep)과 상관없이 넓게 찾는다. 규칙으로 후보를 뽑으면 규칙이 놓친 코드가 데이터에 들어오지 않아
규칙의 재현율을 잴 수 없기 때문이다(datasets/README.md 4절).

후보 종류(kind)
- call: 암호 API의 getInstance 호출(규칙이 보는 5개 + 비교용 안전 API 4개)
- bc: Bouncy Castle 저수준 클래스 생성(new RSAEngine(...) 등)
- literal: 위 호출 밖에 있는 알고리즘 이름 문자열("RSA" 등). 암호처럼 보이지만 암호 API가 아닐 수 있는 코드
- comment: 주석 안의 getInstance(...). 암호처럼 보이는 코드(오탐 측정용)

외부 패키지 없이 쓰기 위해 Java를 완전히 해석하지 않는다. 주석과 문자열을 지운 뒤 괄호 짝으로 메서드 경계를 찾는다.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from functools import cached_property

# 규칙이 보는 API(tools/diagnosis/rules)
RULE_APIS = ("KeyPairGenerator", "KeyFactory", "Signature", "Cipher", "KeyAgreement")
# 비교용으로 같이 뽑는 안전한 암호 API(AES, HMAC, SHA-256 등이 주로 나옴)
CONTRAST_APIS = ("KeyGenerator", "Mac", "MessageDigest", "SecretKeyFactory")
CALL_APIS = RULE_APIS + CONTRAST_APIS

_CALL = re.compile(r"\b(" + "|".join(CALL_APIS) + r")\s*\.\s*getInstance\s*(\()")
_BC = re.compile(
    r"\bnew\s+(?:[A-Za-z_]\w*\s*\.\s*)*"
    r"((?:RSA|EC|ECDSA|ECDH|ECDHC|ECMQV|DSA|DH|Ed25519|Ed448|X25519|X448|PSS|ElGamal)\w*"
    r"(?:KeyPairGenerator|Engine|BlindedEngine|Signer|Agreement|KeyGenerationParameters))\s*(\()"
)
# literal 후보를 찾는 데만 쓰는 알고리즘 이름(양자 취약 공개키 알고리즘)
_ALG_NAMES = (
    r"RSA|EC|ECDSA|ECDH|DSA|DH|DiffieHellman|EdDSA|Ed25519|Ed448|X25519|X448|XDH"
    r"|\w+with(?:RSA|ECDSA|DSA)(?:/\w+)?|RSA/\w+/[\w-]+"
)
_LITERAL = re.compile(r'"(' + _ALG_NAMES + r')"')
_COMMENT_CALL = re.compile(r"\b\w+\s*\.\s*getInstance\s*\(")
_TYPE_DECL = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)")
_BC_PACKAGE = re.compile(r"\b(?:org\.bouncycastle|org\.spongycastle)\s*\.")
_THROWS = re.compile(r"\)\s*throws\s+[\w.<>,?\s]+$")
_NAME_BEFORE_PAREN = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:<[^<>]*>)?$")
_ANON_CLASS = re.compile(r"\bnew\s+[\w.<>?,\s]*$")
_CONTROL_WORDS = {"if", "for", "while", "switch", "catch", "synchronized", "try", "return", "new", "else", "do", "assert"}


@dataclass(frozen=True)
class Candidate:
    line: int  # 1부터
    kind: str  # call | bc | literal | comment
    api: str  # Cipher, RSAEngine, literal:RSA, comment


@dataclass(frozen=True)
class Snippet:
    start_line: int
    end_line: int
    text: str
    scope: str  # method | initializer | statement | comment


def mask(src: str) -> tuple[str, str]:
    """(코드만 남긴 것, 주석만 남긴 것). 지운 자리는 공백으로 채워 위치와 줄 번호를 그대로 둔다.

    문자열·문자 리터럴은 코드 쪽에서 따옴표만 남기고 내용을 공백으로 바꾼다. 텍스트 블록(\"\"\")도 같다.
    """
    code = list(src)
    comments = [c if c == "\n" else " " for c in src]
    i, n = 0, len(src)

    def blank(a: int, b: int, keep_comment: bool = False) -> None:
        for k in range(a, b):
            if src[k] != "\n":
                code[k] = " "
            if keep_comment:
                comments[k] = src[k]

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j, keep_comment=True)
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j, keep_comment=True)
            i = j
        elif src.startswith('"""', i):
            j = src.find('"""', i + 3)
            j = n if j < 0 else j + 3
            blank(i + 3, max(i + 3, j - 3))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, min(j, n))
            i = j + 1
        else:
            i += 1
    return "".join(code), "".join(comments)


def normalized_hash(text: str) -> str:
    """공백을 모두 지운 내용의 해시. 포크·복사본의 같은 메서드를 하나로 센다."""
    return hashlib.sha256(re.sub(r"\s+", "", text).encode("utf-8")).hexdigest()[:16]


class JavaFile:
    """한 파일. 주석·문자열 지우기와 괄호 짝은 한 번만 계산한다."""

    def __init__(self, src: str):
        self.src = src
        self.code, self.comments = mask(src)
        self.lines = src.split("\n")
        self._line_starts = [0]
        for l in self.lines[:-1]:
            self._line_starts.append(self._line_starts[-1] + len(l) + 1)

    def line_of(self, offset: int) -> int:
        lo, hi = 0, len(self._line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._line_starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    @cached_property
    def _pairs(self) -> tuple[dict[int, int], dict[int, int]]:
        """여는 위치 → 닫는 위치. ({…}, (…))"""
        braces: dict[int, int] = {}
        parens: dict[int, int] = {}
        stack: list[tuple[str, int]] = []
        for k, c in enumerate(self.code):
            if c in "{(":
                stack.append((c, k))
            elif c in "})":
                want = "{" if c == "}" else "("
                # 짝이 안 맞는 괄호(깨진 코드)는 맞는 짝이 나올 때까지 버린다
                while stack and stack[-1][0] != want:
                    stack.pop()
                if stack:
                    _, at = stack.pop()
                    (braces if c == "}" else parens)[at] = k
        return braces, parens

    @cached_property
    def _paren_open_by_close(self) -> dict[int, int]:
        return {c: o for o, c in self._pairs[1].items()}

    def _open_paren_of(self, close_at: int) -> int:
        return self._paren_open_by_close.get(close_at, -1)

    def _body_kind(self, brace: int) -> str | None:
        """'{'가 메서드·생성자 본문이면 'method', static 초기화 블록이면 'initializer', 아니면 None."""
        code = self.code
        k = brace - 1
        while k >= 0 and code[k].isspace():
            k -= 1
        if k < 0:
            return None
        head_from = max(0, k - 300)
        t = _THROWS.search(code[head_from:k + 1])
        if t:
            k = head_from + t.start()
        if code[k] == ")":  # 람다 "() -> {"는 '{' 앞이 '>'라서 여기 오지 않는다
            open_paren = self._open_paren_of(k)
            if open_paren < 0:
                return None
            before = code[:open_paren].rstrip()
            name = _NAME_BEFORE_PAREN.search(before[-200:])
            if not name or name.group(1) in _CONTROL_WORDS:
                return None
            if _ANON_CLASS.search(before[-200:]):
                return None
            return "method"
        if code[max(0, k - 5):k + 1] == "static":
            return "initializer"
        return None

    @cached_property
    def _bodies(self) -> list[tuple[int, int, str]]:
        """(선언 시작, 본문 끝, 종류) 목록."""
        result = []
        for open_at, close_at in self._pairs[0].items():
            kind = self._body_kind(open_at)
            if kind:
                result.append((self._decl_start(open_at), close_at, kind))
        return result

    def _decl_start(self, at: int) -> int:
        """선언(애너테이션·제어자 포함)의 시작: 앞쪽에서 괄호 밖의 ';', '{', '}' 바로 뒤."""
        code = self.code
        k, depth = at, 0
        while k > 0:
            c = code[k - 1]
            if c == ")":
                depth += 1
            elif c == "(":
                depth -= 1
            elif depth <= 0 and c in ";{}":
                break
            k -= 1
        # enum 상수 본문(A("x") { ... },)은 앞 상수의 "}," 뒤에서 시작하므로 쉼표도 건너뛴다
        while k < at and (code[k].isspace() or code[k] == ","):
            k += 1
        return k

    def candidates(self) -> list[Candidate]:
        found: dict[tuple[int, str, str], Candidate] = {}
        inside_calls: list[tuple[int, int]] = []  # call·bc 괄호 안(인자). 그 안의 문자열은 literal로 세지 않는다
        parens = self._pairs[1]

        def add(offset: int, kind: str, api: str) -> None:
            line = self.line_of(offset)
            found.setdefault((line, kind, api), Candidate(line, kind, api))

        # 같은 파일에서 정의한 클래스(예: class ECDSAKeyPairGenerator)를 만드는 코드는 Bouncy Castle이 아니다
        own_types = set(_TYPE_DECL.findall(self.code))
        for pattern, kind in ((_CALL, "call"), (_BC, "bc")):
            for m in pattern.finditer(self.code):
                if kind == "bc" and m.group(1) in own_types and not _BC_PACKAGE.search(m.group(0)):
                    continue
                add(m.start(1), kind, m.group(1))
                open_at = m.start(2)
                inside_calls.append((open_at, parens.get(open_at, open_at)))
        for m in _LITERAL.finditer(self.src):
            at = m.start()
            if self.code[at] != '"':  # 주석 안의 문자열
                continue
            if any(a < at < b for a, b in inside_calls):
                continue
            add(at, "literal", "literal:" + m.group(1))
        for m in _COMMENT_CALL.finditer(self.comments):
            add(m.start(), "comment", "comment")
        return sorted(found.values(), key=lambda c: (c.line, c.kind, c.api))

    def snippet(self, line: int) -> Snippet:
        """line을 감싼 가장 안쪽 메서드(없으면 static 초기화 블록, 그것도 없으면 그 문장)."""
        offset = self._line_starts[line - 1]
        line_end = offset + len(self.lines[line - 1])
        best: tuple[int, int, str] | None = None
        for start, end, kind in self._bodies:
            # 그 줄이 선언 시작~본문 끝 안에 있어야 한다(메서드 첫 줄의 애너테이션·시그니처 포함)
            if start <= line_end and end >= offset and (best is None or start > best[0]):
                best = (start, end, kind)
        if best is None and not self._code_line(line):
            return self._comment_block(line)
        if best is None:
            text = self.lines[line - 1]
            start = self._decl_start(offset + len(text) - len(text.lstrip()))
            end = self.code.find(";", offset)
            best = (start, len(self.code) - 1 if end < 0 else end, "statement")
        start, end, scope = best
        start_line, end_line = self.line_of(start), self.line_of(end)
        return Snippet(start_line, end_line, "\n".join(self.lines[start_line - 1:end_line]), scope)

    def _code_line(self, line: int) -> bool:
        """그 줄에 주석·공백이 아닌 코드가 있는가."""
        start = self._line_starts[line - 1]
        return bool(self.code[start:start + len(self.lines[line - 1])].strip())

    def _comment_block(self, line: int, limit: int = 30) -> Snippet:
        """메서드 밖 주석 속 후보: 그 줄이 든 주석 덩어리(코드가 없는 줄이 이어진 곳). 앞뒤 limit줄까지."""
        start = end = line
        while start > 1 and line - start < limit and not self._code_line(start - 1) and self.lines[start - 2].strip():
            start -= 1
        while end < len(self.lines) and end - line < limit and not self._code_line(end + 1) and self.lines[end].strip():
            end += 1
        return Snippet(start, end, "\n".join(self.lines[start - 1:end]), "comment")
