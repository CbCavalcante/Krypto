package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"seguranca/src/cli"
	"seguranca/src/crypto"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := cli.Run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func TestTI01_CalcularSHA256(t *testing.T) {
	tmpDir := t.TempDir()
	docPath := filepath.Join(tmpDir, "documento.txt")
	content := []byte("Certificado academico ficticio\nCodigo: 0001\n")
	if err := os.WriteFile(docPath, content, 0644); err != nil {
		t.Fatalf("falha ao criar arquivo de teste: %v", err)
	}

	sum := sha256.Sum256(content)
	expected := hex.EncodeToString(sum[:])

	code, stdout, stderr := runCLI("hash", docPath)
	if code != 0 {
		t.Fatalf("esperado exit code 0, obtido %d (stderr: %s)", code, stderr)
	}

	got := strings.TrimSpace(stdout)
	if !isLowerHex64(got) {
		t.Fatalf("hash deve ter exatamente 64 caracteres hexadecimais minúsculos, obtido %q", got)
	}
	if got != expected {
		t.Fatalf("hash incorreto: esperado %s, obtido %s", expected, got)
	}

	// Verifica também o comando check com o hash calculado
	checkCode, checkOut, checkErr := runCLI("check", docPath, got)
	if checkCode != 0 {
		t.Fatalf("check deveria retornar 0 para hash válido, obtido %d (stdout: %s, stderr: %s)", checkCode, checkOut, checkErr)
	}
}

func TestTI02_ModificarArquivoCompararHash(t *testing.T) {
	tmpDir := t.TempDir()
	docPath := filepath.Join(tmpDir, "documento.txt")
	if err := os.WriteFile(docPath, []byte("Historico escolar ficticio: Nota 9.0\n"), 0644); err != nil {
		t.Fatalf("falha ao criar arquivo de teste: %v", err)
	}

	origHash, err := crypto.CalculateFileSHA256(docPath)
	if err != nil {
		t.Fatalf("falha ao calcular hash original: %v", err)
	}

	// Adulteração de 1 caractere no documento
	if err := os.WriteFile(docPath, []byte("Historico escolar ficticio: Nota 9.9\n"), 0644); err != nil {
		t.Fatalf("falha ao modificar arquivo de teste: %v", err)
	}

	code, stdout, _ := runCLI("check", docPath, origHash)
	if code == 0 {
		t.Fatalf("esperado código de saída != 0 após alteração do arquivo, obtido 0")
	}
	if !strings.Contains(stdout, "FALHA") {
		t.Fatalf("saída deveria indicar divergência de hash, obtido: %q", stdout)
	}
}

func TestTI03_GerarParDeChavesPEM(t *testing.T) {
	tmpDir := t.TempDir()
	privPath := filepath.Join(tmpDir, "chave_privada.pem")
	pubPath := filepath.Join(tmpDir, "chave_publica.pem")

	code, _, stderr := runCLI("keygen", privPath, pubPath)
	if code != 0 {
		t.Fatalf("keygen falhou com código %d: %s", code, stderr)
	}

	privBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("erro ao ler chave privada gerada: %v", err)
	}
	privBlock, _ := pem.Decode(privBytes)
	if privBlock == nil || privBlock.Type != "PRIVATE KEY" {
		t.Fatalf("chave privada deve ser bloco PEM PKCS#8 (PRIVATE KEY)")
	}
	parsedPriv, err := x509.ParsePKCS8PrivateKey(privBlock.Bytes)
	if err != nil {
		t.Fatalf("chave privada não está em formato PKCS#8 válido: %v", err)
	}
	if _, ok := parsedPriv.(ed25519.PrivateKey); !ok {
		t.Fatalf("chave privada PKCS#8 não é Ed25519")
	}

	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("erro ao ler chave pública gerada: %v", err)
	}
	pubBlock, _ := pem.Decode(pubBytes)
	if pubBlock == nil || pubBlock.Type != "PUBLIC KEY" {
		t.Fatalf("chave pública deve ser bloco PEM SubjectPublicKeyInfo (PUBLIC KEY)")
	}
	parsedPub, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		t.Fatalf("chave pública não está em formato SubjectPublicKeyInfo válido: %v", err)
	}
	if _, ok := parsedPub.(ed25519.PublicKey); !ok {
		t.Fatalf("chave pública SubjectPublicKeyInfo não é Ed25519")
	}
}

func TestTI04_AssinarVerificarArquivoOriginal(t *testing.T) {
	tmpDir := t.TempDir()
	privPath := filepath.Join(tmpDir, "chave_privada.pem")
	pubPath := filepath.Join(tmpDir, "chave_publica.pem")
	sigPath := filepath.Join(tmpDir, "assinatura.sig")
	docPath := filepath.Join(tmpDir, "documento.bin")

	// Inclui bytes binários e quebras CRLF/LF para garantir leitura binária sem normalização
	rawBytes := []byte("Documento\r\nBinario\x00\xff\xfeTesteEd25519")
	if err := os.WriteFile(docPath, rawBytes, 0644); err != nil {
		t.Fatalf("erro ao criar arquivo: %v", err)
	}

	if code, _, stderr := runCLI("keygen", privPath, pubPath); code != 0 {
		t.Fatalf("erro ao gerar chaves: %s", stderr)
	}

	if code, _, stderr := runCLI("sign", docPath, privPath, sigPath); code != 0 {
		t.Fatalf("erro ao assinar arquivo: %s", stderr)
	}

	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatalf("erro ao ler assinatura gerada: %v", err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		t.Fatalf("assinatura deve ter exatamente 64 bytes, obtido %d bytes", len(sigBytes))
	}

	// Confere interoperabilidade direta: Ed25519 aplicado diretamente aos bytes originais sem pré-hash
	pubKey, err := crypto.LoadPublicKeyPEM(pubPath)
	if err != nil {
		t.Fatalf("erro ao carregar chave pública: %v", err)
	}
	if !ed25519.Verify(pubKey, rawBytes, sigBytes) {
		t.Fatalf("assinatura não corresponde diretamente aos bytes originais do arquivo (PureEd25519)")
	}

	code, stdout, stderr := runCLI("verify", docPath, pubPath, sigPath)
	if code != 0 {
		t.Fatalf("verify falhou com código %d (stdout: %s, stderr: %s)", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "ASSINATURA VÁLIDA") {
		t.Fatalf("saída esperada contendo ASSINATURA VÁLIDA, obtido: %q", stdout)
	}
}

func TestTI05_AlterarArquivoAposAssinatura(t *testing.T) {
	tmpDir := t.TempDir()
	privPath := filepath.Join(tmpDir, "chave_privada.pem")
	pubPath := filepath.Join(tmpDir, "chave_publica.pem")
	sigPath := filepath.Join(tmpDir, "assinatura.sig")
	docPath := filepath.Join(tmpDir, "documento.txt")

	if err := os.WriteFile(docPath, []byte("Declaracao original emitida pela instituicao."), 0644); err != nil {
		t.Fatalf("erro ao criar arquivo: %v", err)
	}
	if code, _, stderr := runCLI("keygen", privPath, pubPath); code != 0 {
		t.Fatalf("erro no keygen: %s", stderr)
	}
	if code, _, stderr := runCLI("sign", docPath, privPath, sigPath); code != 0 {
		t.Fatalf("erro no sign: %s", stderr)
	}

	// Adulteração após assinatura
	if err := os.WriteFile(docPath, []byte("Declaracao alterada apos a assinatura!"), 0644); err != nil {
		t.Fatalf("erro ao alterar arquivo: %v", err)
	}

	code, stdout, _ := runCLI("verify", docPath, pubPath, sigPath)
	if code == 0 {
		t.Fatalf("verify deveria falhar com código != 0 para arquivo adulterado")
	}
	if !strings.Contains(stdout, "ASSINATURA INVÁLIDA") {
		t.Fatalf("saída deveria informar ASSINATURA INVÁLIDA, obtido: %q", stdout)
	}
}

func TestTI06_VerificarComOutraChavePublica(t *testing.T) {
	tmpDir := t.TempDir()
	priv1 := filepath.Join(tmpDir, "priv1.pem")
	pub1 := filepath.Join(tmpDir, "pub1.pem")
	priv2 := filepath.Join(tmpDir, "priv2.pem")
	pub2 := filepath.Join(tmpDir, "pub2.pem")
	sigPath := filepath.Join(tmpDir, "assinatura.sig")
	docPath := filepath.Join(tmpDir, "documento.txt")

	if err := os.WriteFile(docPath, []byte("Diploma ficticio assinado pela chave 1."), 0644); err != nil {
		t.Fatalf("erro ao criar arquivo: %v", err)
	}
	if code, _, stderr := runCLI("keygen", priv1, pub1); code != 0 {
		t.Fatalf("erro no keygen 1: %s", stderr)
	}
	if code, _, stderr := runCLI("keygen", priv2, pub2); code != 0 {
		t.Fatalf("erro no keygen 2: %s", stderr)
	}
	if code, _, stderr := runCLI("sign", docPath, priv1, sigPath); code != 0 {
		t.Fatalf("erro ao assinar com priv1: %s", stderr)
	}

	code, stdout, _ := runCLI("verify", docPath, pub2, sigPath)
	if code == 0 {
		t.Fatalf("verify deveria falhar com código != 0 ao usar chave pública de outro par")
	}
	if !strings.Contains(stdout, "ASSINATURA INVÁLIDA") {
		t.Fatalf("saída deveria informar ASSINATURA INVÁLIDA, obtido: %q", stdout)
	}
}

func TestErrosComuns(t *testing.T) {
	tmpDir := t.TempDir()
	privPath := filepath.Join(tmpDir, "priv.pem")
	pubPath := filepath.Join(tmpDir, "pub.pem")
	docPath := filepath.Join(tmpDir, "doc.txt")
	sigPath := filepath.Join(tmpDir, "doc.sig")

	if err := os.WriteFile(docPath, []byte("conteudo de teste"), 0644); err != nil {
		t.Fatalf("erro ao criar arquivo: %v", err)
	}
	if code, _, stderr := runCLI("keygen", privPath, pubPath); code != 0 {
		t.Fatalf("erro no keygen: %s", stderr)
	}

	// 1. Arquivo inexistente
	if code, _, _ := runCLI("hash", filepath.Join(tmpDir, "nao_existe.txt")); code == 0 {
		t.Fatalf("esperado erro para arquivo inexistente no hash")
	}
	if code, _, _ := runCLI("verify", filepath.Join(tmpDir, "nao_existe.txt"), pubPath, sigPath); code == 0 {
		t.Fatalf("esperado erro para arquivo inexistente no verify")
	}

	// 2. Hash de referência com formato inválido
	if code, _, _ := runCLI("check", docPath, "abc123"); code == 0 {
		t.Fatalf("esperado erro para hash de referência inválido")
	}

	// 3. Chaves trocadas (chave pública passada no sign e chave privada no verify)
	if code, _, _ := runCLI("sign", docPath, pubPath, sigPath); code == 0 {
		t.Fatalf("esperado erro ao tentar assinar com chave pública")
	}
	if code, _, stderr := runCLI("sign", docPath, privPath, sigPath); code != 0 {
		t.Fatalf("erro ao assinar com chave privada válida: %s", stderr)
	}
	if code, _, _ := runCLI("verify", docPath, privPath, sigPath); code == 0 {
		t.Fatalf("esperado erro ao tentar verificar com chave privada")
	}

	// 4. Assinatura truncada (!= 64 bytes)
	badSigPath := filepath.Join(tmpDir, "bad.sig")
	if err := os.WriteFile(badSigPath, []byte("assinatura-curta"), 0644); err != nil {
		t.Fatalf("erro ao criar assinatura inválida: %v", err)
	}
	if code, _, _ := runCLI("verify", docPath, pubPath, badSigPath); code == 0 {
		t.Fatalf("esperado erro para assinatura diferente de 64 bytes")
	}

	// 5. Arquivo PEM corrompido
	corruptPEM := filepath.Join(tmpDir, "corrupt.pem")
	if err := os.WriteFile(corruptPEM, []byte("conteudo nao pem"), 0644); err != nil {
		t.Fatalf("erro ao criar PEM corrompido: %v", err)
	}
	if code, _, _ := runCLI("verify", docPath, corruptPEM, sigPath); code == 0 {
		t.Fatalf("esperado erro para PEM corrompido")
	}
}
