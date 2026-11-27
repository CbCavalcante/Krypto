# Relatório Técnico Simplificado — Etapa 1

## 7.1 Identificação

- **Integrantes:** Washington Ferreira, Gabriel Yepez, Cauã Bernardo
- **Disciplina / Turma:** Segurança da Informação
- **Linguagem:** Go (Golang 1.22+)
- **Repositório:** https://github.com/ferreiraashi/Krypto (tag de entrega: `v1.0-entrega`)

---

## 7.2 Descrição da Solução

A ferramenta `seguranca` foi implementada integralmente na biblioteca padrão do Go (`stdlib`), sem dependências externas, assegurando compilação simples, portabilidade e reprodutibilidade por terceiros:

- **Pacotes utilizados:** `crypto/sha256`, `crypto/ed25519`, `crypto/x509`, `crypto/rand`, `crypto/subtle`, `encoding/pem` e `encoding/hex`.
- **Organização do código:**
  - `main.go` e `src/cli/cli.go`: interpretação de subcomandos, preservação da ordem exata dos argumentos, mensagens claras em português e controle rigoroso dos códigos de saída (`0` em sucesso; `!= 0` em divergência, assinatura inválida ou erro).
  - `src/crypto/hash.go`: leitura binária via streaming (`io.Copy`) para cálculo de SHA-256 em 64 caracteres hexadecimais minúsculos e comparação em tempo constante (`subtle.ConstantTimeCompare`).
  - `src/crypto/keys.go`: geração de chaves Ed25519 com CSPRNG do sistema (`crypto/rand`) e serialização/validação PEM em **PKCS#8** (`PRIVATE KEY`, permissão `0600`) e **SubjectPublicKeyInfo** (`PUBLIC KEY`, permissão `0644`).
  - `src/crypto/signature.go`: leitura binária integral sem alteração de codificação e assinatura **PureEd25519** diretamente sobre os bytes originais do arquivo (sem pré-hash na aplicação), gerando e validando exatamente **64 bytes** binários.

---

## 7.3 Funcionalidades Implementadas

| Requisito | Descrição | Implementação / Subcomando |
| :--- | :--- | :--- |
| **R01** | Gerar par de chaves Ed25519 (PEM PKCS#8 e SPKI) | `GenerateEd25519KeyPair` (`keygen`) |
| **R02** | Calcular SHA-256 de qualquer arquivo em modo binário | `CalculateFileSHA256` (`hash`) |
| **R03** | Comparar SHA-256 calculado com hash de referência | `VerifyFileSHA256` (`check`) |
| **R04** | Assinar arquivo digitalmente com chave privada Ed25519 | `SignFile` (`sign`) |
| **R05** | Verificar assinatura digital com chave pública correspondente | `VerifyFileSignature` (`verify`) |
| **R06** | Rejeitar assinaturas inválidas, adulterações e entradas inválidas | `VerifyFileSignature` / `cli.Run` (`verify`) |

---

## 7.4 Testes Realizados

Os testes automatizados utilizam exclusivamente documentos fictícios (`exemplos/`) e arquivos temporários gerados em execução via `go test -v ./tests/...`:

| ID | Caso de Teste | Resultado Esperado | Resultado Obtido | Evidência |
| :--- | :--- | :--- | :--- | :--- |
| **TI01** | Calcular SHA-256 de arquivo e validar formato | Hash correto (64 hex minúsculos) e `exit 0` no `check` | Aprovado | `TestTI01_CalcularSHA256` em `tests/integration_test.go` |
| **TI02** | Modificar arquivo e comparar com hash original | Divergência identificada (`FALHA`, `exit != 0`) | Aprovado | `TestTI02_ModificarArquivoCompararHash` em `tests/integration_test.go` |
| **TI03** | Gerar par de chaves Ed25519 | Arquivos PEM PKCS#8 e SPKI válidos | Aprovado | `TestTI03_GerarParDeChavesPEM` em `tests/integration_test.go` |
| **TI04** | Assinar e verificar arquivo original | Assinatura de 64 bytes válida (`exit 0`) | Aprovado | `TestTI04_AssinarVerificarArquivoOriginal` em `tests/integration_test.go` |
| **TI05** | Alterar arquivo após assinatura | Assinatura rejeitada (`ASSINATURA INVÁLIDA`, `exit != 0`) | Aprovado | `TestTI05_AlterarArquivoAposAssinatura` em `tests/integration_test.go` |
| **TI06** | Verificar assinatura com outra chave pública | Assinatura rejeitada (`ASSINATURA INVÁLIDA`, `exit != 0`) | Aprovado | `TestTI06_VerificarComOutraChavePublica` em `tests/integration_test.go` |
| **Extra** | Arquivos ausentes, chaves trocadas, PEM inválido, assinatura truncada | Erros tratados com mensagens claras e `exit != 0` | Aprovado | `TestErrosComuns` em `tests/integration_test.go` |

---

## 7.5 Análise Técnica e Conclusão

**Limitações da ferramenta:** A solução didática não implementa infraestrutura de chaves públicas (PKI/certificados X.509) para vincular a chave pública à identidade da instituição, armazena a chave privada em disco sem cifragem por senha (passphrase) ou módulo de hardware (HSM), não inclui carimbo de tempo (*timestamping*) nem mecanismos de revogação de chaves, e carrega o arquivo inteiro em memória na assinatura/verificação PureEd25519.

1. **Por que um hash SHA-256 isolado não comprova a autoria de um documento?**  
   Porque o SHA-256 é uma função determinística pública sem segredo envolvido. Qualquer pessoa pode alterar o documento, recalcular o novo hash SHA-256 e substituí-lo; o hash garante apenas integridade se obtido por um canal confiável, mas não identifica nem autentica quem gerou o arquivo.
2. **Qual é a função das chaves pública e privada na assinatura digital?**  
   A **chave privada** permanece sob sigilo exclusivo do emissor e é usada para gerar a assinatura matemática sobre os dados (comprovando autoria e não repúdio). A **chave pública** é distribuída livremente e permite que qualquer destinatário verifique se a assinatura foi gerada pela chave privada correspondente e se os bytes do arquivo permanecem íntegros.
3. **Por que a alteração de um documento assinado invalida sua assinatura?**  
   A verificação Ed25519 depende criptograficamente de todos os bytes da mensagem original. Como o algoritmo utiliza funções de hash internas (SHA-512 no Ed25519) com efeito avalanche, a modificação de um único bit no arquivo altera completamente o resumo verificado pela equação da curva elíptica, fazendo a verificação falhar.
4. **Quais cuidados adicionais seriam necessários para utilizar a solução em produção?**  
   Proteger chaves privadas em HSM/KMS ou cifradas com passphrase forte (PKCS#8 criptografado), emitir certificados digitais X.509 assinados por Autoridade Certificadora (AC) confiável com políticas de rotação e revogação (CRL/OCSP), aplicar carimbo de tempo confiável (TSA) e registrar logs de auditoria e controle de acesso.
