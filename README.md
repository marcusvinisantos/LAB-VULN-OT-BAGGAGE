# Laboratório OT — Sistema de Manuseio de Bagagens (Cenário 2)

Ambiente industrial simplificado (OT) de esteiras de bagagem de aeroporto,
**deliberadamente vulnerável**, para estudo de segurança em **Kali Linux**.
O foco são **vulnerabilidades de OT/ICS** (camada Modbus/PLC) — **não** falhas
de aplicação web.

> ⚠️ **Uso restrito a laboratório isolado.** Nunca conecte a redes reais.

---

## Estrutura do projeto

Os arquivos foram entregues de forma "plana" (com prefixo `pasta__arquivo`).
Recrie a árvore abaixo no Kali, removendo o prefixo:

```
ot-baggage-lab/
├── docker-compose.yml              (docker-compose.yml)
├── README.md                       (README.md)
├── VULNERABILITIES.md              (VULNERABILITIES.md)
├── plc/
│   ├── plc_server.py               (plc__plc_server.py)
│   ├── requirements.txt            (plc__requirements.txt)
│   └── Dockerfile                  (plc__Dockerfile)
├── hmi/
│   ├── app.py                      (hmi__app.py)
│   ├── requirements.txt            (hmi__requirements.txt)
│   ├── Dockerfile                  (hmi__Dockerfile)
│   └── templates/
│       ├── login.html              (hmi__templates__login.html)
│       ├── dashboard.html          (hmi__templates__dashboard.html)
│       └── logs.html               (hmi__templates__logs.html)
└── analysis/
    ├── recon.py                    (analysis__recon.py)
    └── ot_exploits.py              (analysis__ot_exploits.py)
```

Renomear rapidamente (no Kali, dentro da pasta dos arquivos):

```bash
mkdir -p ot-baggage-lab/plc ot-baggage-lab/hmi/templates ot-baggage-lab/analysis
mv plc__plc_server.py        ot-baggage-lab/plc/plc_server.py
mv plc__requirements.txt     ot-baggage-lab/plc/requirements.txt
mv plc__Dockerfile           ot-baggage-lab/plc/Dockerfile
mv hmi__app.py               ot-baggage-lab/hmi/app.py
mv hmi__requirements.txt     ot-baggage-lab/hmi/requirements.txt
mv hmi__Dockerfile           ot-baggage-lab/hmi/Dockerfile
mv hmi__templates__login.html      ot-baggage-lab/hmi/templates/login.html
mv hmi__templates__dashboard.html  ot-baggage-lab/hmi/templates/dashboard.html
mv hmi__templates__logs.html       ot-baggage-lab/hmi/templates/logs.html
mv analysis__recon.py        ot-baggage-lab/analysis/recon.py
mv analysis__ot_exploits.py  ot-baggage-lab/analysis/ot_exploits.py
mv docker-compose.yml VULNERABILITIES.md README.md ot-baggage-lab/
```

---

## Como rodar

### Opção A — Docker (recomendado)

```bash
cd ot-baggage-lab
docker compose up --build
```

- HMI: http://localhost:8080  (login: `operador` / `operador`)
- PLC: Modbus TCP em `localhost:5020`

### Opção B — Direto (sem Docker)

```bash
pip install pymodbus==3.6.9 Flask==3.0.3

# Terminal 1 - PLC
cd ot-baggage-lab/plc && python plc_server.py

# Terminal 2 - HMI
cd ot-baggage-lab/hmi && PLC_HOST=127.0.0.1 PLC_PORT=5020 python app.py
```

---

## Fluxo de estudo (análise assistida por IA)

1. **Reconhecimento:** `python analysis/recon.py`
   Lê todos os registros do PLC sem autenticação e imprime o mapa de memória.
2. **Compreensão com IA:** cole a saída no chat da IA e peça para inferir a
   função de cada registro e apontar quais escritas seriam perigosas.
3. **Exploração** (contra o seu próprio lab): use `analysis/ot_exploits.py`:

   ```bash
   python analysis/ot_exploits.py recon
   python analysis/ot_exploits.py scanner-bypass     # burla inspeção raio-X
   python analysis/ot_exploits.py misroute --gate 1  # desvia a bagagem
   python analysis/ot_exploits.py disable-safety     # anula o E-STOP
   python analysis/ot_exploits.py overspeed          # dano físico no motor
   python analysis/ot_exploits.py false-data         # engana a HMI
   python analysis/ot_exploits.py replay             # replay de comando
   python analysis/ot_exploits.py dos                # halt do controlador
   python analysis/ot_exploits.py reset              # restaura estado seguro
   ```

4. **Observe a HMI** reagindo (e sendo enganada em `false-data`).
5. **Mitigações:** discuta as contramedidas em `VULNERABILITIES.md`.

### Ferramentas extras do Kali (opcionais)

- `nmap -p5020 --script modbus-discover localhost` — descoberta Modbus.
- **Wireshark** com dissector Modbus — captura em texto claro (VULN-OT-09).
- **Metasploit** módulos `auxiliary/scanner/scada/modbusclient` etc.

---

## Vulnerabilidades de OT cobertas

Detalhes, exploração e mitigação (com MITRE ATT&CK for ICS) em
[`VULNERABILITIES.md`](VULNERABILITIES.md):

1. Modbus sem autenticação (leitura/escrita livre)
2. Bypass do scanner de raio-X
3. Redirecionamento de bagagem (misrouting)
4. Anulação do intertravamento de E-STOP (safety bypass)
5. Modificação de parâmetro → dano físico (overspeed)
6. Injeção de dados falsos na HMI (spoofing de telemetria)
7. Replay de comando (sem anti-replay)
8. Negação de serviço (halt do controlador)
9. Tráfego em texto claro (sem criptografia)
10. Rede plana / interface OT exposta
