"""후보 찾기와 메서드 잘라내기 시험. 외부 패키지와 Semgrep 없이 돈다."""

import textwrap
import unittest

from labeling.javasrc import JavaFile, mask, normalized_hash

SRC = textwrap.dedent('''\
    package a;

    import java.security.*;
    import javax.crypto.*;

    /** 예: Cipher.getInstance("RSA") 처럼 쓰지 말 것 */
    class Keys {
        static final String ALG = "RSA";
        private static final MessageDigest MD = init();
        static {
            Security.addProvider(null);
            KeyPairGenerator.getInstance("EC");
        }

        @Deprecated
        public KeyPair make(String alg)
                throws Exception {
            // 아래는 RSA
            KeyPairGenerator g = KeyPairGenerator.getInstance(
                    "RSA");
            String s = "Signature.getInstance(\\"DSA\\") { not code }";
            Runnable r = () -> {
                try { Cipher.getInstance("AES/GCM/NoPadding"); } catch (Exception e) { }
            };
            if (alg.equals("DH")) {
                return null;
            }
            return g.generateKeyPair();
        }

        Object anon() {
            return new Object() {
                final Mac mac = Mac.getInstance("HmacSHA256");
                byte[] sign() throws Exception {
                    return Signature.getInstance("SHA256withECDSA").sign();
                }
            };
        }

        void bc() {
            org.bouncycastle.crypto.AsymmetricBlockCipher c = new org.bouncycastle.crypto.engines.RSAEngine();
            new ECDSASigner();
            new RSAPublicKeySpec(null, null);
            System.out.println("EC");
        }
    }
    ''')


class MaskTest(unittest.TestCase):
    def test_주석과_문자열_내용은_지우고_위치는_그대로(self):
        code, comments = mask('a = "x{y}"; // b { c\n/* d } */ e;')
        self.assertEqual(len(code), len('a = "x{y}"; // b { c\n/* d } */ e;'))
        self.assertNotIn("{", code)
        self.assertNotIn("}", code)
        self.assertIn("// b { c", comments)
        self.assertEqual(code.count("\n"), 1)

    def test_이스케이프된_따옴표와_문자_리터럴(self):
        code, _ = mask("""s = "a\\"{"; c = '{'; d = '\\'';""")
        self.assertNotIn("{", code)

    def test_텍스트_블록(self):
        code, _ = mask('s = """\n  { "RSA" }\n  """; x();')
        self.assertNotIn("{", code)
        self.assertIn("x();", code)


class CandidatesTest(unittest.TestCase):
    def setUp(self):
        self.f = JavaFile(SRC)
        self.found = {(c.line, c.kind, c.api) for c in self.f.candidates()}

    def line(self, text, nth=1):
        hits = [i + 1 for i, l in enumerate(SRC.split("\n")) if text in l]
        return hits[nth - 1]

    def test_암호_API_호출(self):
        self.assertIn((self.line('KeyPairGenerator.getInstance("EC")'), "call", "KeyPairGenerator"), self.found)
        self.assertIn((self.line("KeyPairGenerator g ="), "call", "KeyPairGenerator"), self.found)
        self.assertIn((self.line("AES/GCM"), "call", "Cipher"), self.found)  # 람다 안
        self.assertIn((self.line("SHA256withECDSA"), "call", "Signature"), self.found)  # 익명 클래스 안

    def test_Bouncy_Castle_생성은_정해진_클래스만(self):
        self.assertIn((self.line("new org.bouncycastle"), "bc", "RSAEngine"), self.found)
        self.assertIn((self.line("new ECDSASigner"), "bc", "ECDSASigner"), self.found)
        self.assertFalse(any(api == "RSAPublicKeySpec" for _, _, api in self.found))

    def test_같은_파일에서_정의한_클래스는_bc가_아니다(self):
        src = textwrap.dedent('''\
            class ECDSAKeyPairGenerator {
                static void main(String[] a) {
                    new ECDSAKeyPairGenerator().run();
                    new org.bouncycastle.crypto.generators.ECDSAKeyPairGenerator();
                    new RSAEngine();
                }
            }
            ''')
        found = {(c.line, c.kind, c.api) for c in JavaFile(src).candidates()}
        self.assertNotIn((3, "bc", "ECDSAKeyPairGenerator"), found)
        self.assertIn((4, "bc", "ECDSAKeyPairGenerator"), found)  # 패키지까지 적은 Bouncy Castle 클래스
        self.assertIn((5, "bc", "RSAEngine"), found)

    def test_호출_인자가_아닌_알고리즘_문자열은_literal(self):
        self.assertIn((self.line('ALG = "RSA"'), "literal", "literal:RSA"), self.found)
        self.assertIn((self.line('alg.equals("DH")'), "literal", "literal:DH"), self.found)
        self.assertIn((self.line('println("EC")'), "literal", "literal:EC"), self.found)

    def test_여러_줄_호출의_인자는_literal로_세지_않는다(self):
        self.assertFalse(any(l == self.line('"RSA");') and k == "literal" for l, k, _ in self.found))
        self.assertFalse(any(k == "literal" and api == "literal:EC" and l == self.line('getInstance("EC")')
                             for l, k, api in self.found))

    def test_문자열_속_코드는_후보가_아니다(self):
        self.assertFalse(any(l == self.line("not code") for l, _, _ in self.found))

    def test_주석_속_getInstance는_comment(self):
        self.assertIn((self.line("처럼 쓰지 말 것"), "comment", "comment"), self.found)
        self.assertFalse(any(l == self.line("처럼 쓰지 말 것") and k != "comment" for l, k, _ in self.found))


class SnippetTest(unittest.TestCase):
    def setUp(self):
        self.f = JavaFile(SRC)
        self.lines = SRC.split("\n")

    def line(self, text):
        return next(i + 1 for i, l in enumerate(self.lines) if text in l)

    def test_메서드_전체를_애너테이션부터_자른다(self):
        s = self.f.snippet(self.line("KeyPairGenerator g ="))
        self.assertEqual("method", s.scope)
        self.assertTrue(s.text.lstrip().startswith("@Deprecated"), s.text[:40])
        self.assertTrue(s.text.rstrip().endswith("}"))
        self.assertIn("return g.generateKeyPair();", s.text)
        self.assertNotIn("Object anon()", s.text)

    def test_람다_안이면_바깥_메서드(self):
        s = self.f.snippet(self.line("AES/GCM"))
        self.assertIn("public KeyPair make", s.text)

    def test_익명_클래스_안이면_그_안의_메서드(self):
        s = self.f.snippet(self.line("SHA256withECDSA"))
        self.assertTrue(s.text.lstrip().startswith("byte[] sign()"), s.text[:40])

    def test_익명_클래스의_필드_초기화면_바깥_메서드(self):
        s = self.f.snippet(self.line("HmacSHA256"))
        self.assertEqual("method", s.scope)
        self.assertTrue(s.text.lstrip().startswith("Object anon()"), s.text[:40])

    def test_static_초기화_블록(self):
        s = self.f.snippet(self.line('getInstance("EC")'))
        self.assertEqual("initializer", s.scope)
        self.assertTrue(s.text.lstrip().startswith("static {"))

    def test_필드는_그_문장(self):
        s = self.f.snippet(self.line('ALG = "RSA"'))
        self.assertEqual("statement", s.scope)
        self.assertEqual('static final String ALG = "RSA";', s.text.strip())

    def test_if_while은_메서드로_보지_않는다(self):
        s = self.f.snippet(self.line('alg.equals("DH")'))
        self.assertIn("public KeyPair make", s.text)

    def test_메서드_밖_주석_속_후보는_그_주석_덩어리만(self):
        src = "class A {\n    void a() {}\n\n    // 옛 코드\n    // KeyFactory.getInstance(\"RSA\");\n    // return null;\n\n" + "    int x;\n" * 50 + "}\n"
        f = JavaFile(src)
        line = src.split("\n").index('    // KeyFactory.getInstance("RSA");') + 1
        self.assertEqual("comment", f.candidates()[0].kind)
        s = f.snippet(line)
        self.assertEqual("comment", s.scope)
        self.assertEqual(["    // 옛 코드", '    // KeyFactory.getInstance("RSA");', "    // return null;"], s.text.split("\n"))

    def test_본문이_있는_enum_상수는_그_상수부터(self):
        src = 'enum Alg {\n    A("x") {\n        int n() { return 1; }\n    },\n    B("RSA") {\n        Object k() throws Exception { return Cipher.getInstance("RSA"); }\n    };\n}\n'
        f = JavaFile(src)
        s = f.snippet(6)
        self.assertTrue(s.text.lstrip().startswith("Object k()"), s.text)
        lit = f.snippet(5)
        self.assertTrue(lit.text.lstrip().startswith('B("RSA")'), lit.text)

    def test_깨진_코드에서도_예외_없이_돌려준다(self):
        f = JavaFile("class A { void m() { Cipher.getInstance(\"RSA\"); ")
        s = f.snippet(1)
        self.assertIn("Cipher.getInstance", s.text)


class HashTest(unittest.TestCase):
    def test_공백만_다르면_같다(self):
        self.assertEqual(normalized_hash("void m() {\n  a();\n}"), normalized_hash("void m(){a();}"))
        self.assertNotEqual(normalized_hash("a();"), normalized_hash("b();"))


if __name__ == "__main__":
    unittest.main()
