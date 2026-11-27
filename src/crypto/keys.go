package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// readBinaryFile valida o caminho e lê todos os bytes do arquivo sem alterar codificação ou conteúdo.
func readBinaryFile(filePath string) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, fmt.Errorf("caminho do arquivo não pode ser vazio")
	}

	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("não foi possível acessar o arquivo %q: %w", filePath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("o caminho %q é um diretório, não um arquivo", filePath)
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("erro ao ler o arquivo %q: %w", filePath, err)
	}
	return data, nil
}

func loadPEMBlock(path, expectedType, unexpectedType, unexpectedMsg string) ([]byte, error) {
	data, err := readBinaryFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("arquivo %q não contém um bloco PEM válido", path)
	}
	if block.Type == unexpectedType {
		return nil, fmt.Errorf("%s", unexpectedMsg)
	}
	if block.Type != expectedType {
		return nil, fmt.Errorf("tipo de bloco PEM inválido em %q: esperado %q, encontrado %q", path, expectedType, block.Type)
	}

	return block.Bytes, nil
}

// GenerateEd25519KeyPair gera um par de chaves Ed25519 e salva a chave privada
// em formato PEM PKCS#8 e a chave pública em formato PEM SubjectPublicKeyInfo.
func GenerateEd25519KeyPair(privKeyPath, pubKeyPath string) error {
	if strings.TrimSpace(privKeyPath) == "" || strings.TrimSpace(pubKeyPath) == "" {
		return fmt.Errorf("os caminhos das chaves privada e pública não podem ser vazios")
	}

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("erro ao gerar par de chaves Ed25519: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("erro ao serializar chave privada em PKCS#8: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privDER,
	})
	if err := os.WriteFile(privKeyPath, privPEM, 0600); err != nil {
		return fmt.Errorf("erro ao salvar chave privada em %q: %w", privKeyPath, err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("erro ao serializar chave pública em SubjectPublicKeyInfo: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})
	if err := os.WriteFile(pubKeyPath, pubPEM, 0644); err != nil {
		return fmt.Errorf("erro ao salvar chave pública em %q: %w", pubKeyPath, err)
	}

	return nil
}

// LoadPrivateKeyPEM carrega uma chave privada Ed25519 a partir de um arquivo PEM PKCS#8.
func LoadPrivateKeyPEM(privKeyPath string) (ed25519.PrivateKey, error) {
	derBytes, err := loadPEMBlock(
		privKeyPath,
		"PRIVATE KEY",
		"PUBLIC KEY",
		fmt.Sprintf("arquivo %q contém uma chave pública, mas era esperada uma chave privada PKCS#8", privKeyPath),
	)
	if err != nil {
		return nil, fmt.Errorf("erro ao ler chave privada: %w", err)
	}

	parsed, err := x509.ParsePKCS8PrivateKey(derBytes)
	if err != nil {
		return nil, fmt.Errorf("erro ao interpretar chave privada PKCS#8 em %q: %w", privKeyPath, err)
	}

	privKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("a chave privada não é do tipo Ed25519")
	}
	return privKey, nil
}

// LoadPublicKeyPEM carrega uma chave pública Ed25519 a partir de um arquivo PEM SubjectPublicKeyInfo.
func LoadPublicKeyPEM(pubKeyPath string) (ed25519.PublicKey, error) {
	derBytes, err := loadPEMBlock(
		pubKeyPath,
		"PUBLIC KEY",
		"PRIVATE KEY",
		fmt.Sprintf("arquivo %q contém uma chave privada, mas era esperada uma chave pública SubjectPublicKeyInfo", pubKeyPath),
	)
	if err != nil {
		return nil, fmt.Errorf("erro ao ler chave pública: %w", err)
	}

	parsed, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		return nil, fmt.Errorf("erro ao interpretar chave pública SubjectPublicKeyInfo em %q: %w", pubKeyPath, err)
	}

	pubKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("a chave pública não é do tipo Ed25519")
	}
	return pubKey, nil
}
