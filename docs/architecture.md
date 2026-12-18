# Arquitetura — Verificador de Portas Abertas

## Visão geral

Verifica quais portas TCP estão abertas em computadores próprios ou em
laboratório autorizado, para entender serviços expostos. MVP funcional em um
único arquivo `src/main.py`, somente biblioteca padrão do Python 3.10+
(testado em 2026-12-17).

## Componentes

- **Entrada e validação**: `argparse` em português; `validar_host()` normaliza
  (aceita colar URL e IPv6 entre colchetes) e valida nome/IP;
  `analisar_portas()` interpreta listas e intervalos (`22,80,8000-8010`),
  remove duplicados, rejeita valores fora de 1-65535 e impõe o limite de
  256 portas por execução.
- **Trava ética**: localhost (`127.0.0.1`, `localhost`, `::1` e qualquer
  endereço de loopback) é permitido direto. Host externo só é verificado com
  `--autorizado` ou confirmação interativa digitando `AUTORIZADO`; sem
  terminal e sem a flag, a ferramenta recusa com código de saída 2, antes de
  qualquer conexão.
- **Núcleo**: `verificar(host, portas, timeout, conector)` recebe a função de
  conexão injetada — `conectar_real` (connect scan TCP via
  `socket.connect_ex`, classificando aberta/fechada/filtrada-sem-resposta) ou
  `conectar_simulado` (resultado fictício fixo, sem rede). A injeção permite
  testar tudo com mocks e um servidor efêmero em localhost.
- **Serviços e recomendações**: mapa embutido de 20 portas comuns com nome do
  serviço (com `socket.getservbyport` como reserva) e recomendações
  defensivas para portas sensíveis abertas (telnet, smb, bancos, rdp…).
- **Saída**: `formatar()` gera texto legível, JSON estruturado ou CSV;
  `--saida` grava em arquivo.

## Fluxo

```text
host + portas -> validação -> localhost/autorização? -> conexões TCP/simulação
              -> estado + serviço + recomendações -> texto/JSON/CSV (+ arquivo)
```

## Limites

Somente TCP com conexão completa, verificação sequencial, sem detecção de
versão de serviço. Ver "Limites honestos" no README.

## Princípios

- Menor fluxo completo, testável sem rede externa.
- Falhar de forma segura: na dúvida sobre autorização, não conectar.
- Nenhum dado coletado além do resultado pedido; nada é enviado a terceiros.
