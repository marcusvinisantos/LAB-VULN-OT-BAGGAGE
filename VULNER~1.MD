# Catálogo de Vulnerabilidades OT — Laboratório de Bagagens (Cenário 2)

> **Escopo:** vulnerabilidades de **OT/ICS** na camada Modbus/PLC.
> Vulnerabilidades de aplicação web (SQLi, XSS, command injection etc.) foram
> **deliberadamente removidas** — não são o foco deste laboratório.
> Ambiente **isolado**, apenas para estudo.

Cada item traz: descrição, onde está no código, como explorar (via
`analysis/ot_exploits.py`), técnica **MITRE ATT&CK for ICS** e mitigação.

---

## Por que essas falhas são reais

O protocolo **Modbus** foi criado em 1979 para redes seriais confiáveis e **não
possui autenticação, criptografia nem verificação de integridade**. Em sistemas
de bagagem de aeroporto, os controladores são tipicamente PLCs cujas interfaces
às vezes ficam expostas na rede, e muitos dispositivos OT não suportam
autenticação moderna. Pesquisas e relatórios do setor descrevem exatamente os
abusos reproduzidos aqui: parar esteiras, **redirecionar uma mala para outro
voo**, **impedir a inspeção secundária** (burlar a detecção de explosivos),
**injetar mensagens falsas para a SCADA/HMI**, além de **replay** e **injeção de
comando falso** no Modbus.

---

## VULN-OT-01 — Ausência de autenticação no Modbus (leitura/escrita livre)

- **Descrição:** o servidor Modbus aceita qualquer cliente da rede para ler
  (FC03/FC01) e escrever (FC06/FC16/FC05) sem credenciais.
- **Código:** `plc/plc_server.py` (servidor sem qualquer camada de auth).
- **Exploração:** `python ot_exploits.py recon`
- **MITRE ATT&CK ICS:** T0846 (Remote System Discovery), T0855 (Unauthorized
  Command Message).
- **Impacto:** base para todos os demais ataques.
- **Mitigação:** segmentação de rede/zonas (IEC 62443), Modbus sobre TLS ou
  gateway com autenticação, firewall industrial com whitelist de função/registro,
  ACL por origem.

## VULN-OT-02 — Bypass do scanner de raio-X

- **Descrição:** `SCANNER_MODE` é um holding register gravável; valor `2`
  coloca o scanner em **BYPASS**, e as malas deixam de ir à inspeção secundária.
- **Código:** `plc/plc_server.py` (lógica do `SCANNER_MODE`).
- **Exploração:** `python ot_exploits.py scanner-bypass`
- **MITRE ATT&CK ICS:** T0855 (Unauthorized Command Message), T0831 (Manipulation
  of Control).
- **Impacto:** burla a triagem de segurança — risco de contrabando/explosivos.
- **Mitigação:** lógica de segurança no PLC que rejeite o modo BYPASS sem chave
  física/autorização; registros críticos somente-leitura via rede; detecção de
  mudança anômala de modo.

## VULN-OT-03 — Redirecionamento de bagagem (misrouting)

- **Descrição:** posições dos desviadores (`DIVERTER_1/2`) são graváveis; um
  atacante reencaminha uma mala para outro gate/voo ou a tira da inspeção.
- **Código:** `plc/plc_server.py` (registros `DIV1`/`DIV2`).
- **Exploração:** `python ot_exploits.py misroute --gate 1`
- **MITRE ATT&CK ICS:** T0855, T0831 (Manipulation of Control).
- **Impacto:** mala embarca em voo errado / contorna a triagem.
- **Mitigação:** reconciliação de roteamento com o sistema de tag (BSM/IATA),
  validação cruzada, alarmes para desvios não programados.

## VULN-OT-04 — Anulação do intertravamento de E-STOP (safety bypass)

- **Descrição:** a coil `MAINT_OVERRIDE` anula o intertravamento que deveria
  parar a esteira ao acionar a parada de emergência. Com override, a esteira
  continua rodando mesmo com `EMERGENCY_STOP=1`.
- **Código:** `plc/plc_server.py` (bloco do `simulation_loop`).
- **Exploração:** `python ot_exploits.py disable-safety`
- **MITRE ATT&CK ICS:** T0858 (Change Operating Mode), T0800 (Activate Firmware
  Update Mode/abuso de manutenção), T0880 (Loss of Safety).
- **Impacto:** risco físico direto a operadores (esmagamento) — falha de
  segurança funcional.
- **Mitigação:** intertravamentos de segurança em hardware (relé de segurança/
  SIL) independentes da lógica gravável; E-STOP cabeado; override apenas com
  chave física e fora da rede.

## VULN-OT-05 — Modificação de parâmetro de segurança → dano físico (overspeed)

- **Descrição:** `MAX_SPEED_LIMIT` é gravável; removendo o limite e forçando
  velocidade máxima, o motor superaquece até a **falha permanente** (`MOTOR_FAULT`).
- **Código:** `plc/plc_server.py` (aquecimento/`MOTOR_FAULT`).
- **Exploração:** `python ot_exploits.py overspeed`
- **MITRE ATT&CK ICS:** T0836 (Modify Parameter), T0832 (Manipulation of View se
  combinado), T0879 (Damage to Property).
- **Impacto:** dano ao equipamento, parada não programada, custo de manutenção.
- **Mitigação:** limites de segurança imutáveis na firmware do PLC, proteção de
  setpoints, monitoramento de temperatura com trip independente.

## VULN-OT-06 — Injeção de dados falsos para a HMI (spoofing de telemetria)

- **Descrição:** sem integridade, o atacante escreve valores falsos (ex.:
  `MOTOR_TEMP`, `BAG_COUNT`) que a HMI exibe como reais, escondendo o estado
  perigoso do operador.
- **Código:** a HMI (`hmi/app.py`) confia nos registros lidos do PLC.
- **Exploração:** `python ot_exploits.py false-data`
- **MITRE ATT&CK ICS:** T0856 (Spoof Reporting Message), T0832 (Manipulation of
  View).
- **Impacto:** operador toma decisões erradas; ataque permanece oculto.
- **Mitigação:** assinatura/validação de telemetria, sensores redundantes,
  detecção de anomalias (valores fisicamente impossíveis), historiador com
  verificação cruzada.

## VULN-OT-07 — Ataque de replay (sem anti-replay)

- **Descrição:** Modbus não tem número de sequência nem timestamp; um comando
  legítimo capturado pode ser **reenviado** e é aceito.
- **Código:** característica do protocolo (servidor em `plc/plc_server.py`).
- **Exploração:** `python ot_exploits.py replay`
- **MITRE ATT&CK ICS:** T0801 (Monitor Process State) + T0855 (replay de comando).
- **Impacto:** reverter ações do operador, reaplicar estados maliciosos.
- **Mitigação:** canais autenticados com nonce/sequência (Modbus/TLS), gateways
  com proteção anti-replay, monitoração de duplicidade de frames.

## VULN-OT-08 — Negação de serviço por halt do controlador

- **Descrição:** `CONTROLLER_HALT` gravável congela todo o processamento do PLC.
  Representa o abuso de funções de diagnóstico/manutenção que param o controlador.
- **Código:** `plc/plc_server.py` (checagem de `CONTROLLER_HALT`).
- **Exploração:** `python ot_exploits.py dos`  (restaurar: `... reset`)
- **MITRE ATT&CK ICS:** T0814 (Denial of Service), T0881 (Service Stop).
- **Impacto:** paralisação total da triagem de bagagem — voos atrasados.
- **Mitigação:** desabilitar/restringir funções de diagnóstico via rede,
  rate-limiting, watchdog, segmentação e monitoramento de disponibilidade.

## VULN-OT-09 — Falta de criptografia (tráfego em texto claro)

- **Descrição:** todo o tráfego Modbus trafega em claro; com um sniffer
  (ex.: Wireshark, dissector Modbus) é possível ler comandos e valores.
- **Exploração:** capturar a porta 5020 enquanto roda qualquer subcomando.
- **MITRE ATT&CK ICS:** T0842 (Network Sniffing), T0830 (Adversary-in-the-Middle).
- **Impacto:** reconhecimento e captura de comandos para replay.
- **Mitigação:** Modbus/TLS, VPN/segmento dedicado, criptografia de enlace.

## VULN-OT-10 — Rede plana / interface OT exposta

- **Descrição:** PLC e HMI na mesma rede sem segmentação; a porta do PLC fica
  acessível diretamente (no lab, `5020` exposta no host).
- **Código:** `docker-compose.yml` (porta do PLC publicada para fins de lab).
- **MITRE ATT&CK ICS:** T0883 (Internet Accessible Device), T0886 (Remote Services).
- **Impacto:** superfície de ataque ampla; movimento lateral facilitado.
- **Mitigação:** modelo Purdue/IEC 62443 com zonas e conduítes, DMZ OT,
  jump host, remoção da publicação direta da porta do PLC.

---

## Roteiro sugerido de análise assistida por IA

1. `python analysis/recon.py` — capture o mapa de registros e cole para a IA.
2. Peça à IA para **inferir a função de cada registro** pelo comportamento.
3. Peça para a IA listar **quais escritas seriam perigosas e por quê**.
4. Execute os subcomandos de `ot_exploits.py` e observe a HMI reagir.
5. Compare as conclusões da IA com este catálogo e discuta as **mitigações**.

## Referências

- Dark Reading — *Airports & Operational Technology: 4 Attack Scenarios*.
- NCC Group — *Safeguarding the Future of Air Travel: Baggage Handling and OT*.
- Armis — *Checked Bags, Unchecked Access: Third-Party Risk in Airport BHS*.
- IOActive — *Navigating the Cybersecurity Threatscape of Today's Airports*.
- Literatura acadêmica sobre **replay** e **false command injection** em Modbus/SCADA.
- MITRE ATT&CK for ICS — https://attack.mitre.org/matrices/ics/
