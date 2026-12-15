# In-Band Network Telemetry (INT) em P4

Implementação de **telemetria de rede em banda (INT)** em P4₁₆ para o switch
de software BMv2 (arquitetura V1Model). Além do encaminhamento IPv4, cada switch
do caminho insere no próprio pacote um registro com informações sobre a sua
passagem, permitindo que o destino reconstrua o caminho percorrido salto a salto.

## O que o projeto faz

- **Encaminhamento IPv4 (L3)** com tabela LPM: troca dos MACs, decremento de TTL
  e recálculo do checksum IPv4.
- **Cabeçalhos INT customizados** (EtherType `0x1212`), inseridos entre o
  Ethernet e o IPv4:
  - **Cabeçalho pai** (`int_pai_t`, 9 bytes): tamanho de cada registro, número de
    registros e uma flag de estouro de MTU.
  - **Cabeçalho filho** (`int_filho_t`, 13 bytes, um por switch): ID do switch,
    porta de entrada, porta de saída e timestamp de enfileiramento.
- **Parser com laço** que lê uma quantidade variável de cabeçalhos filhos
  (pilha de até 10 saltos).
- **Controle de MTU**: se adicionar um novo registro fizer o pacote passar de
  1500 bytes, o switch não insere o registro e marca a flag `estouro_mtu`.
- **ID do switch configurado pelo plano de controle** (P4Runtime), via a tabela
  `int_setup`.
- **Receptor em Python/Scapy** (`receive.py`) que decodifica os cabeçalhos INT bit
  a bit e mostra o caminho percorrido pelo pacote.

## Formato dos cabeçalhos

```
Ethernet (etherType = 0x1212)
└── INT pai   | tamanho_filho (32) | quantidade_filhos (32) | estouro_mtu (1) | padding (7) |
    └── INT filho × N
        | id_switch (32) | porta_entrada (9) | porta_saida (9) | timestamp (48) | padding (6) |
        └── IPv4 (original)
```

## Topologia

Topologia em triângulo com 3 switches (`s1`, `s2`, `s3`), cada um ligado a um host:

```
        h1
        |
        s1
       /  \
     s2 —— s3
     |      |
     h2     h3
```

Configuração em [`triangle-topo/`](triangle-topo/): `topology.json` descreve os
enlaces e os hosts, e os arquivos `sX-runtime.json` contêm as regras instaladas
via P4Runtime (rotas IPv4 e o ID de cada switch).

## Estrutura

| Arquivo | Descrição |
|---|---|
| `basic.p4` | Programa P4: parser, ingress (encaminhamento + INT), egress (porta de saída e timestamp), deparser |
| `send.py` | Envia um pacote TCP/IPv4 com Scapy |
| `receive.py` | Captura pacotes e decodifica os cabeçalhos INT |
| `triangle-topo/` | Topologia e regras do plano de controle |
| `Makefile` | Compila e sobe a topologia no Mininet |

## Como executar

O projeto usa a infraestrutura dos [tutoriais do p4lang](https://github.com/p4lang/tutorials)
(Mininet, BMv2, p4c e o `utils/Makefile`). Coloque esta pasta dentro de
`tutorials/exercises/` (o `Makefile` inclui `../../utils/Makefile`) e rode:

```bash
make run
```

No prompt do Mininet, abra terminais para os hosts:

```bash
mininet> xterm h1 h2
```

No `h2`, inicie o receptor:

```bash
./receive.py
```

No `h1`, envie um pacote:

```bash
./send.py 10.0.2.2 "Olá, INT!"
```

O `h2` mostrará cada salto (ID do switch, portas de entrada e saída e timestamp)
e, em seguida, o pacote IPv4 original.

Para encerrar e limpar:

```bash
make stop
make clean
```

## Resultados

**Telemetria salto a salto.** Pacote enviado de `h2` para `h1`, passando por
`s2` e `s1`. O receptor mostra o registro de cada switch (ID, portas de entrada
e saída e timestamp de enfileiramento) e, em seguida, o pacote IPv4 original
intacto:

<img src="docs/img/resultado-int.png" alt="Saída do receive.py com dois saltos de telemetria" width="420">

**Proteção de MTU.** Com um pacote próximo de 1500 bytes, os switches não inserem
registros, para não ultrapassar o MTU, e marcam a flag `estouro_mtu`. O receptor
avisa que a telemetria está incompleta:

<img src="docs/img/resultado-mtu.png" alt="Saída do receive.py com alerta de estouro de MTU" width="600">

O relatório completo do trabalho, com as decisões de implementação, está em
[`docs/relatorio.pdf`](docs/relatorio.pdf).

## Tecnologias

P4₁₆ · BMv2 (`simple_switch_grpc`) · P4Runtime · Mininet · Python · Scapy

## Créditos

Trabalho prático de graduação. O esqueleto (`basic.p4`, scripts e
Makefile) vem dos [tutoriais do p4lang](https://github.com/p4lang/tutorials)
(licença Apache-2.0). A telemetria INT foi implementada por mim.
