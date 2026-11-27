package cli

import (
	"fmt"
	"io"
	"strings"

	"seguranca/src/crypto"
)

const usageText = `Uso: seguranca <comando> [argumentos]

Comandos disponíveis:
  keygen <chave_privada.pem> <chave_publica.pem>
      Gera um par de chaves Ed25519 (PKCS#8 e SubjectPublicKeyInfo).

  hash <arquivo>
      Calcula e exibe o hash SHA-256 do arquivo (64 caracteres hexadecimais minúsculos).

  check <arquivo> <HASH_REFERENCIA>
      Compara o hash SHA-256 calculado do arquivo com o valor de referência.

  sign <arquivo> <chave_privada.pem> <assinatura.sig>
      Assina digitalmente os bytes do arquivo com Ed25519 (gera 64 bytes binários).

  verify <arquivo> <chave_publica.pem> <assinatura.sig>
      Verifica a assinatura digital Ed25519 de um arquivo utilizando a chave pública.

  help
      Exibe esta mensagem de ajuda.
`

// Run executa o comando CLI correspondente e retorna o código de saída do processo.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, "Erro: nenhum comando informado.\n\n")
		fmt.Fprint(stderr, usageText)
		return 2
	}

	cmd := args[0]
	cmdArgs := args[1:]

	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0

	case "keygen":
		return handleKeygen(cmdArgs, stdout, stderr)

	case "hash":
		return handleHash(cmdArgs, stdout, stderr)

	case "check":
		return handleCheck(cmdArgs, stdout, stderr)

	case "sign":
		return handleSign(cmdArgs, stdout, stderr)

	case "verify":
		return handleVerify(cmdArgs, stdout, stderr)

	default:
		fmt.Fprintf(stderr, "Erro: comando desconhecido %q.\n\n", cmd)
		fmt.Fprint(stderr, usageText)
		return 2
	}
}

func handleKeygen(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "Erro: uso correto: seguranca keygen <chave_privada.pem> <chave_publica.pem>")
		return 2
	}

	privPath, pubPath := args[0], args[1]
	if err := crypto.GenerateEd25519KeyPair(privPath, pubPath); err != nil {
		fmt.Fprintf(stderr, "Erro ao gerar chaves: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Par de chaves Ed25519 gerado com sucesso:\n  Chave privada (PKCS#8): %s\n  Chave pública (SPKI):   %s\n", privPath, pubPath)
	return 0
}

func handleHash(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "Erro: uso correto: seguranca hash <arquivo>")
		return 2
	}

	hash, err := crypto.CalculateFileSHA256(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "Erro ao calcular hash: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, hash)
	return 0
}

func handleCheck(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "Erro: uso correto: seguranca check <arquivo> <HASH_REFERENCIA>")
		return 2
	}

	filePath, expectedHash := args[0], args[1]
	matches, actualHash, err := crypto.VerifyFileSHA256(filePath, expectedHash)
	if err != nil {
		fmt.Fprintf(stderr, "Erro na verificação de hash: %v\n", err)
		return 1
	}

	if matches {
		fmt.Fprintln(stdout, "OK: O hash SHA-256 corresponde ao valor de referência.")
		return 0
	}

	fmt.Fprintf(stdout, "FALHA: O hash SHA-256 NÃO corresponde ao valor de referência.\n  Calculado:  %s\n  Referência: %s\n",
		actualHash, strings.ToLower(strings.TrimSpace(expectedHash)))
	return 1
}

func handleSign(args []string, stdout, stderr io.Writer) int {
	if len(args) != 3 {
		fmt.Fprintln(stderr, "Erro: uso correto: seguranca sign <arquivo> <chave_privada.pem> <assinatura.sig>")
		return 2
	}

	filePath, privPath, sigPath := args[0], args[1], args[2]
	if err := crypto.SignFile(filePath, privPath, sigPath); err != nil {
		fmt.Fprintf(stderr, "Erro ao assinar arquivo: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Arquivo assinado com sucesso. Assinatura salva em: %s\n", sigPath)
	return 0
}

func handleVerify(args []string, stdout, stderr io.Writer) int {
	if len(args) != 3 {
		fmt.Fprintln(stderr, "Erro: uso correto: seguranca verify <arquivo> <chave_publica.pem> <assinatura.sig>")
		return 2
	}

	filePath, pubPath, sigPath := args[0], args[1], args[2]
	valid, err := crypto.VerifyFileSignature(filePath, pubPath, sigPath)
	if err != nil {
		fmt.Fprintf(stderr, "ASSINATURA INVÁLIDA: %v\n", err)
		return 1
	}

	if valid {
		fmt.Fprintln(stdout, "ASSINATURA VÁLIDA: A autenticidade e a integridade do arquivo foram confirmadas.")
		return 0
	}

	fmt.Fprintln(stdout, "ASSINATURA INVÁLIDA: O arquivo foi adulterado ou a assinatura não corresponde à chave pública informada.")
	return 1
}
