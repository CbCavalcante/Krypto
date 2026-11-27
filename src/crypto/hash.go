package crypto

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

// CalculateFileSHA256 lê um arquivo em modo binário e retorna seu hash SHA-256
// formatado em exatamente 64 caracteres hexadecimais minúsculos.
func CalculateFileSHA256(filePath string) (string, error) {
	if strings.TrimSpace(filePath) == "" {
		return "", fmt.Errorf("caminho do arquivo não pode ser vazio")
	}

	info, err := os.Stat(filePath)
	if err != nil {
		return "", fmt.Errorf("não foi possível acessar o arquivo %q: %w", filePath, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("o caminho %q é um diretório, não um arquivo", filePath)
	}

	file, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("erro ao abrir o arquivo %q: %w", filePath, err)
	}
	defer file.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("erro ao ler os bytes do arquivo %q: %w", filePath, err)
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// VerifyFileSHA256 calcula o hash SHA-256 de um arquivo e compara com o hash
// de referência informado usando comparação em tempo constante.
func VerifyFileSHA256(filePath string, expectedHash string) (bool, string, error) {
	normalized := strings.ToLower(strings.TrimSpace(expectedHash))
	if len(normalized) != sha256.Size*2 {
		return false, "", fmt.Errorf("hash de referência inválido: deve conter exatamente 64 caracteres hexadecimais")
	}
	if _, err := hex.DecodeString(normalized); err != nil {
		return false, "", fmt.Errorf("hash de referência inválido: contém caracteres não hexadecimais")
	}

	actualHash, err := CalculateFileSHA256(filePath)
	if err != nil {
		return false, "", err
	}

	matches := subtle.ConstantTimeCompare([]byte(actualHash), []byte(normalized)) == 1
	return matches, actualHash, nil
}
