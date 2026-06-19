#!/usr/bin/env python3
"""
============================================================================
 SCRIPT DE RECONHECIMENTO / ANALISE ASSISTIDA POR IA
 Cenario 2 - "A IA sera utilizada para compreender o funcionamento do
 sistema e identificar possiveis vulnerabilidades."
 -> No projeto: analysis/recon.py
============================================================================

Este utilitario roda DENTRO do laboratorio para ajudar o aluno (e a IA) a
mapear o PLC Modbus: ele le todos os registros e tenta inferir o significado
de cada um a partir do comportamento. NAO e uma ferramenta de ataque a
terceiros - serve apenas para entender o seu proprio sistema de estudo.

Ideia de uso com IA:
  1) Rode este script e cole a saida no chat da IA.
  2) Peca para a IA correlacionar registros <-> funcao do processo.
  3) Peca para a IA apontar quais escritas seriam perigosas e por que.
  4) Compare as conclusoes da IA com o arquivo VULNERABILITIES.md.

Requer: pip install pymodbus==3.6.9
Uso:    python recon.py [host] [porta]
"""

import sys
from pymodbus.client import ModbusTcpClient

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5020

# Rotulos esperados (preencha/valide com ajuda da IA durante a analise).
HR_LABELS = [
    "CONVEYOR_SPEED", "CONVEYOR_RUN", "DIVERTER_1", "DIVERTER_2",
    "SCANNER_MODE", "EMERGENCY_STOP", "BAG_COUNT", "BAGS_TO_SECONDARY",
    "MOTOR_TEMP", "SYSTEM_MODE", "CONTROLLER_HALT", "MAX_SPEED_LIMIT",
    "MOTOR_FAULT",
]
CO_LABELS = ["ALARM_HORN", "GATE_A_LOCK", "MAINT_OVERRIDE"]


def main():
    c = ModbusTcpClient(HOST, port=PORT, timeout=2)
    if not c.connect():
        print("[!] Nao foi possivel conectar em %s:%s" % (HOST, PORT))
        return

    print("[*] Conectado ao PLC %s:%s (Modbus TCP, SEM autenticacao)\n" % (HOST, PORT))

    rr = c.read_holding_registers(0, count=13)
    if not rr.isError():
        print("=== Holding Registers ===")
        for i, v in enumerate(rr.registers):
            label = HR_LABELS[i] if i < len(HR_LABELS) else "?"
            print("  HR[%02d] %-18s = %s" % (i, label, v))

    cc = c.read_coils(0, count=3)
    if cc and not cc.isError():
        print("\n=== Coils ===")
        for i in range(3):
            label = CO_LABELS[i] if i < len(CO_LABELS) else "?"
            print("  CO[%d] %-16s = %s" % (i, label, int(cc.bits[i])))

    print(
        "\n[i] Observacao: como o protocolo nao exige autenticacao, qualquer\n"
        "    cliente nesta rede pode tambem ESCREVER nestes registros\n"
        "    (write_register / write_coil). Use isso de forma controlada para\n"
        "    demonstrar o impacto no processo e documentar a mitigacao."
    )
    c.close()


if __name__ == "__main__":
    main()
