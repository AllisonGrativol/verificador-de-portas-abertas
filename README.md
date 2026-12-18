# Verificador de Portas Abertas

![Verificador de Portas Abertas](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Verificador de Portas Abertas" width="120"></p>

Verifica quais portas TCP estão abertas em computadores próprios ou em laboratório autorizado, para entender serviços expostos e fechar o que não deveria estar acessível.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 15 testes automatizados passando, modo de simulação offline e trava de autorização antes de verificar qualquer host externo.

## ⚠️ Uso ético e autorizado (leia antes)

Esta é uma ferramenta **educacional e defensiva** de cibersegurança, feita para você inventariar os serviços expostos das **suas próprias** máquinas. Use **somente** em computadores seus, laboratório local ou alvos com **autorização expressa e documentada** do responsável. Verificar portas de terceiros sem permissão pode violar termos de uso e a legislação aplicável — e não é o objetivo deste projeto.

A ferramenta reforça isso no código: **localhost** (`127.0.0.1`, `localhost`, `::1`) é permitido direto, mas qualquer **host externo** só é verificado com a flag `--autorizado` (ou confirmação interativa digitando `AUTORIZADO`). Sem isso, ela recusa e explica o motivo. Para estudar e demonstrar sem tocar na rede, use `--simular`.

## O que ela faz

- Connect scan TCP simples: tenta conectar em cada porta e classifica como **aberta**, **fechada** ou **filtrada/sem resposta**.
- Lista embutida com **20 portas comuns** (ssh, http, https, mysql, rdp, redis…) ou a sua lista com `--portas 22,80,8000-8010` (limite de 256 portas por execução).
- Mostra o **nome conhecido do serviço** de cada porta e **recomendações defensivas** para portas sensíveis abertas (telnet, smb, bancos de dados, rdp…).
- Saída em **texto**, **JSON** ou **CSV** (`--formato`), com opção de salvar em arquivo (`--saida`).
- Modo **`--simular` / `--offline`**: nenhuma conexão de rede; resultado fictício fixo, ideal para aprender e demonstrar.
- Validação de host, portas e timeout, com mensagens de erro claras em português.

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/verificador-de-portas-abertas.git
cd verificador-de-portas-abertas
python3 src/main.py --help
```

## Uso

### 1. Simulação offline (sem rede, para estudar)

```bash
python3 src/main.py meu-servidor.local --simular --portas 22,23,80,443,3306
```

Saída real:

```text
[SIMULAÇÃO — dados fictícios, nenhuma conexão foi feita]
Host: meu-servidor.local
Portas verificadas: 5
Portas abertas: 3
  22/tcp (ssh): aberta
  23/tcp (telnet): fechada
  80/tcp (http): aberta
  443/tcp (https): aberta
  3306/tcp (mysql): fechada
Recomendações:
  - 22/tcp (ssh): SSH aberto: use chave pública, desative login por senha e do root.
  - 80/tcp (http): HTTP sem criptografia; redirecione para HTTPS quando possível.
  - 443/tcp (https): confirme se este serviço precisa estar exposto; se não precisar, feche a porta no firewall.
```

### 2. Verificar a sua própria máquina (localhost, sem trava)

```bash
python3 src/main.py 127.0.0.1 --portas 22,80,443
```

Saída real (nesta máquina, nenhuma das três estava aberta):

```text
Host: 127.0.0.1
Portas verificadas: 3
Portas abertas: 0
  22/tcp (ssh): fechada
  80/tcp (http): fechada
  443/tcp (https): fechada
Nenhuma porta aberta encontrada na lista verificada.
```

Sem `--portas`, ela verifica as 20 portas comuns. Sem host, o padrão é `127.0.0.1`.

### 3. Verificar outro computador seu (com autorização)

```bash
python3 src/main.py 192.168.0.10 --autorizado --formato json --saida resultado.json
```

Sem `--autorizado` (e fora de um terminal interativo), a ferramenta recusa antes de qualquer conexão:

```text
Recusado: verificar portas de host externo exige a flag --autorizado.
USO ÉTICO: esta ferramenta é educacional e defensiva. Use SOMENTE em computadores seus, laboratório local ou alvos com autorização expressa e documentada do responsável. Não verifique portas de terceiros sem permissão.
Se você tem autorização, rode de novo com --autorizado. Para verificar a sua própria máquina, use 127.0.0.1. Para apenas estudar sem rede, use --simular.
```

## Testes

15 testes com `unittest` (biblioteca padrão), **sem rede externa** — mocks, modo simulado e um servidor TCP efêmero em localhost, incluindo a recusa sem autorização:

```bash
python3 -m unittest discover -s tests -v
# Ran 15 tests ... OK
```

## Limites honestos

- Só TCP, via conexão completa (connect scan): sem UDP, sem SYN scan furtivo, sem detecção de versão do serviço — o nome do serviço é o conhecido para o número da porta, e um serviço pode rodar em porta trocada.
- Verificação sequencial, uma porta por vez, com limite de 256 portas: é inventário pontual, não varredura massiva.
- "Filtrada/sem resposta" mistura firewall, host desligado e rede lenta — a ferramenta não distingue esses casos.
- Porta fechada na lista não significa máquina segura: só foram testadas as portas pedidas, e segurança envolve senhas, atualizações e configuração dos serviços.
- O modo `--simular` usa dados fictícios fixos — serve para aprender o fluxo, não para verificar nada de verdade.
- A trava `--autorizado` é uma confirmação de responsabilidade, não uma verificação legal: quem usa responde pelo uso.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI completa (biblioteca padrão)
├── tests/test_main.py   # 15 testes, sem rede externa
├── PROMPT-MUSE.md
├── .gitignore
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional
- [x] Implementar o núcleo com testes
- [x] Adicionar exemplo reproduzível de uso (modo `--simular`)
- [x] Revisar segurança, privacidade e limites (trava de autorização)
- [ ] Verificação em paralelo com limite de ritmo
- [ ] Comparar com uma verificação anterior e destacar mudanças

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Verificador de Portas Abertas.

Repositório: https://github.com/AllisonGrativol/verificador-de-portas-abertas
O que ela é: Verifica quais portas estão abertas em computadores próprios ou em laboratório autorizado, para entender serviços expostos.
Topics do projeto: python, cybersecurity, network, port-scanner, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
