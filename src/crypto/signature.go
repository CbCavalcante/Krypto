package crypto

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
)

// SignFile assina diretamente os bytes originais de um arquivo utilizando
// PureEd25519 (sem pré-hash) e grava a assinatura binária de exatos 64 bytes.
func SignFile(filePath, privKeyPath, sigOutPath string) error {
	if strings.TrimSpace(sigOutPath) == "" {
		return fmt.Errorf("o caminho de saída da assinatura não pode ser vazio")
	}

	data, err := readBinaryFile(filePath)
	if err != nil {
		return err
	}

	privKey, err := LoadPrivateKeyPEM(privKeyPath)
	if err != nil {
		return err
	}

	signature := ed25519.Sign(privKey, data)
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("tamanho inesperado da assinatura gerada: %d bytes", len(signature))
	}

	if err := os.WriteFile(sigOutPath, signature, 0644); err != nil {
		return fmt.Errorf("erro ao gravar arquivo de assinatura %q: %w", sigOutPath, err)
	}

	return nil
}

// VerifyFileSignature verifica a assinatura digital Ed25519 (exatos 64 bytes)
// diretamente sobre os bytes originais do arquivo utilizando a chave pública PEM.
func VerifyFileSignature(filePath, pubKeyPath, sigPath string) (bool, error) {
	data, err := readBinaryFile(filePath)
	if err != nil {
		return false, err
	}

	pubKey, err := LoadPublicKeyPEM(pubKeyPath)
	if err != nil {
		return false, err
	}

	sigBytes, err := readBinaryFile(sigPath)
	if err != nil {
		return false, fmt.Errorf("erro ao ler arquivo de assinatura: %w", err)
	}

	if len(sigBytes) != ed25519.SignatureSize {
		return false, fmt.Errorf("tamanho de assinatura inválido: esperado %d bytes, recebido %d bytes", ed25519.SignatureSize, len(sigBytes))
	}

	valid := ed25519.Verify(pubKey, data, sigBytes)
	return valid, nil
}
