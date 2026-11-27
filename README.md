# Ferramenta Criptográfica CLI — Segurança da Informação (Etapa 1)

Ferramenta de linha de comando (`seguranca`) implementada em **Go** utilizando exclusivamente a biblioteca padrão da linguagem para cálculo e verificação de hashes **SHA-256**, geração de pares de chaves **Ed25519**, assinatura digital e verificação de autenticidade e integridade de documentos digitais.

---

## Pré-requisitos

- **Go 1.22** ou superior (`go version`).
- Nenhuma dependência externa é necessária (apenas `stdlib` do Go).

---

## Instalação e Compilação

Clone o repositório e compile o binário executável a partir da raiz do projeto:

```bash
go build -o seguranca .
```

> Alternativamente, todos os comandos abaixo podem ser executados diretamente sem pré-compilação usando `go run . <comando> ...`.

---

## Comandos Disponíveis

A ordem dos argumentos segue estritamente o contrato de interoperabilidade do projeto:

### 1. Gerar par de chaves Ed25519 (`keygen`)
Gera a chave privada em formato **PEM PKCS#8** (`PRIVATE KEY`) e a chave pública em formato **PEM SubjectPublicKeyInfo** (`PUBLIC KEY`):

```bash
./seguranca keygen chave_privada.pem chave_publica.pem
```

### 2. Calcular hash SHA-256 (`hash`)
Lê o arquivo em modo binário e imprime o digest SHA-256 em **64 caracteres hexadecimais minúsculos**:

```bash
./seguranca hash exemplos/documento.txt
```

### 3. Comparar hash SHA-256 (`check`)
Compara o hash SHA-256 calculado do arquivo com um valor de referência. Retorna código de saída `0` se houver correspondência e `!= 0` caso contrário:

```bash
./seguranca check exemplos/documento.txt <HASH_REFERENCIA>
```

### 4. Assinar arquivo digitalmente (`sign`)
Aplica a assinatura **PureEd25519** diretamente sobre os bytes originais do arquivo (sem pré-hash na aplicação) e grava um arquivo binário de exatamente **64 bytes**:

```bash
./seguranca sign exemplos/documento.txt chave_privada.pem assinatura.sig
```

### 5. Verificar assinatura digital (`verify`)
Verifica a assinatura de 64 bytes utilizando a chave pública correspondente e os bytes originais do arquivo. Retorna código de saída `0` quando válida e `!= 0` quando inválida ou em caso de erro:

```bash
./seguranca verify exemplos/documento.txt chave_publica.pem assinatura.sig
```

---

## Exemplo Completo de Uso

```bash
# 1. Compilar a ferramenta
go build -o seguranca .

# 2. Gerar chaves Ed25519
./seguranca keygen /tmp/priv.pem /tmp/pub.pem

# 3. Calcular e conferir hash SHA-256
HASH=$(./seguranca hash exemplos/documento.txt)
./seguranca check exemplos/documento.txt "$HASH"

# 4. Assinar e verificar documento fictício
./seguranca sign exemplos/documento.txt /tmp/priv.pem /tmp/doc.sig
./seguranca verify exemplos/documento.txt /tmp/pub.pem /tmp/doc.sig
```

---

## Testes Automatizados

A suíte de testes automatizados cobre os cenários **TI01 a TI06** e casos de erro comuns (arquivos inexistentes, chaves trocadas, PEM corrompido, assinatura truncada e hash de referência inválido):

```bash
go test -v ./tests/...
```

---

## Estrutura do Repositório

```text
.
├── go.mod                      # Definição do módulo Go (sem dependências externas)
├── main.go                     # Ponto de entrada da aplicação CLI
├── README.md                   # Instruções de compilação, uso e testes
├── src/
│   ├── cli/
│   │   └── cli.go              # Interpretador de comandos, saídas e códigos de retorno
│   └── crypto/
│       ├── hash.go             # R02 e R03: cálculo e comparação SHA-256
│       ├── keys.go             # R01: geração e leitura PEM Ed25519 (PKCS#8 / SPKI)
│       └── signature.go        # R04, R05 e R06: assinatura e verificação Ed25519
├── tests/
│   └── integration_test.go     # Suíte automatizada (TI01 a TI06 + tratamento de erros)
├── exemplos/
│   ├── documento.txt           # Declaração fictícia para testes
│   └── historico_academico.txt # Histórico fictício para testes
└── docs/
    └── RELATORIO_TECNICO.md    # Relatório técnico simplificado (Etapa 1)
```

Para mais detalhes arquiteturais e análise técnica, consulte [docs/RELATORIO_TECNICO.md](docs/RELATORIO_TECNICO.md).
