# Relatório de Validação Cruzada (Etapa 2)

**Disciplina:** Segurança da Informação, IFAM, turma V
**Grupo avaliador ([CONFIRMAR: Grupo 08]):** Cauã Bernardo Cavalcante Saraiva, Washington da Cunha e Gabriel Yepez
**Repositório avaliador:** [CONFIRMAR: https://github.com/ferreiraashi/Krypto]
**Grupo avaliado:** Luís Phillipe Ruiz Gama, Larissa Ribeiro Savino e Mariane dos Santos Oliveira
**Repositório avaliado:** https://github.com/lpruiz1/seguranca-grupo-luis-larissa-mariane
**Versão testada:** commit `6808531f4696c2b1b9535deef0622f35061b46df` (`6808531`)
**Ferramenta avaliada:** `src/seguranca.py`
**Data dos testes:** 04/12/2026
**Ambiente:** Windows 11 (Git Bash / MINGW64), Python 3.15.2, `cryptography` e `pytest` 9.2.0 instalados via `requirements.txt` em ambiente virtual (`venv`) novo criado conforme o README. Para conferir os resultados usamos referências independentes (`sha256sum`) e a implementação da ferramenta do nosso grupo para interoperabilidade.

## 1. Resultado geral

Os 8 testes obrigatórios foram executados sobre a versão entregue na Etapa 1 sem modificação no código-fonte. A ferramenta instalou conforme o README, calculou e comparou hashes SHA-256 corretamente, gerou chaves Ed25519 nos formatos PEM especificados (PKCS#8 e SubjectPublicKeyInfo), assinou e verificou documentos, rejeitou arquivos adulterados e chaves públicas incompatíveis, e validou a assinatura gerada pela ferramenta do nosso grupo no teste de interoperabilidade (T08).

Estados: **AP** = aprovado, **RE** = reprovado, **BL** = bloqueado.

| Teste | Descrição | Esperado | Observado | Estado | Evidência |
|---|---|---|---|---|---|
| T01 | Instalar e executar conforme o README | Instalação sem passos extras e ajuda/testes funcionando | `venv` criado e `pip install -r requirements.txt` concluído sem erros. `python src/seguranca.py --help` lista os 5 subcomandos (`keygen`, `hash`, `check`, `sign`, `verify`) e `python -m pytest -v` executa 12 testes passando (100%). | AP | `docs/evidencias/t01_instalacao_e_testes.txt` |
| T02 | SHA-256 contra referência independente | Hash igual ao de referência | O hash gerado por `python src/seguranca.py hash exemplos/declaracao_ficticia.txt` coincidiu integralmente com o valor calculado pelo utilitário independente `sha256sum`. | AP | `docs/evidencias/t02_hash_referencia.txt` |
| T03 | Alterar arquivo e comparar hash | Hash muda e `check` recusa | No arquivo íntegro `doc_t03.txt`, `check` retornou `OK` (código 0). Após acrescentar 1 byte (`x`), `check` detectou a divergência e retornou `FALHA` (código 1). | AP | `docs/evidencias/t03_check_modificado.txt`, `docs/evidencias/doc_t03.txt` |
| T04 | Gerar par Ed25519 em PEM | Chave privada PKCS#8 e pública SPKI | `keygen` saiu com código 0 e gerou arquivos PEM com cabeçalhos padrão `-----BEGIN PRIVATE KEY-----` (PKCS#8) e `-----BEGIN PUBLIC KEY-----` (SubjectPublicKeyInfo). | AP | `docs/evidencias/t04_keygen_pem.txt` |
| T05 | Assinar e verificar o original | Assinatura de 64 bytes e verificação válida | `sign` gerou assinatura binária de exatamente 64 bytes (`doc_a.sig`) e `verify` no arquivo original retornou `VÁLIDA` (código 0). | AP | `docs/evidencias/t05_sign_verify_ok.txt` |
| T06 | Alterar o arquivo após assinar | Verificação rejeitada | Após acrescentar 1 byte (`y`) em `doc_t06.txt` mantendo a assinatura original, `verify` retornou `INVÁLIDA` (código 1). | AP | `docs/evidencias/t06_alterado_rejeitado.txt`, `docs/evidencias/doc_t06.txt` |
| T07 | Verificar com outra chave pública | Verificação rejeitada | Após gerar um segundo par de chaves (`priv_b.pem` / `pub_b.pem`), `verify` usando `pub_b.pem` sobre `doc_a.sig` retornou `INVÁLIDA` (código 1). | AP | `docs/evidencias/t07_outra_chave_rejeitada.txt` |
| T08 | Assinar com a nossa ferramenta e verificar com a avaliada | Assinatura aceita | Nossa ferramenta gerou o par Ed25519 (PEM SPKI) e a assinatura binária de 64 bytes sobre `exemplos/declaracao_ficticia.txt`. O comando `python src/seguranca.py verify` validou a assinatura externa com resposta `VÁLIDA` (código 0). | AP | `docs/evidencias/t08_interoperabilidade.txt` |

## 2. Observações

- **Suíte automatizada do repositório.** Além dos comandos manuais de T01 a T08, executamos `python -m pytest -v`, que coletou e aprovou todos os 12 testes unitários e de integração do projeto (`test_ti01` a `test_ti06`, interoperabilidade e casos de erro como arquivo inexistente, hash malformado, chaves trocadas, assinatura de tamanho incorreto e diretório passado como arquivo).
- **Códigos de saída padronizados.** A CLI respeita rigorosamente os códigos `0` (sucesso), `1` (falha de verificação) e `2` (erro de uso/arquivo/chave), conforme documentado no `README.md`.
- **Chave privada sem senha.** O comando `keygen` exporta a chave privada PKCS#8 sem criptografia por senha (`NoEncryption`), limitação já conhecida e declarada pelo grupo no relatório técnico da Etapa 1.

## 3. Não conformidades

Não foram observadas não conformidades nos testes executados (T01 a T08).

## 4. Limitações desta avaliação

- Os testes foram executados em ambiente Windows 11 utilizando Git Bash (MINGW64) e Python 3.15.2; não foram executados testes nativos em Linux ou macOS.
- O teste de interoperabilidade (T08) validou o fluxo de assinatura gerada pela ferramenta do grupo avaliador e verificada pela ferramenta avaliada, conforme especificado no roteiro da Etapa 2.
- Não foram realizados testes de estresse de desempenho com arquivos de grande porte.

## 5. Conclusão técnica

- **Grau de atendimento aos requisitos:** a ferramenta avaliada atende integralmente aos requisitos funcionais e criptográficos estabelecidos para cálculo/comparação de SHA-256 e geração/verificação de assinaturas digitais Ed25519.
- **Resultado do teste de interoperabilidade (T08):** aprovado; a ferramenta verificou corretamente a assinatura Ed25519 bruta de 64 bytes acompanhada de chave pública PEM SubjectPublicKeyInfo gerada externamente.
- **Principais problemas e limitações:** nenhum defeito funcional ou falha de interoperabilidade foi identificado. Permanecem apenas as limitações estruturais já previstas no escopo didático (ausência de senha na chave privada, ausência de certificados digitais/ICP e ausência de carimbo de tempo).
- **Classificação final: Conforme.** Todos os 8 testes obrigatórios aplicáveis foram aprovados (AP) com evidências reproduzíveis.

Os logs e evidências detalhadas estão disponíveis em `docs/evidencias/` no repositório do grupo avaliador.