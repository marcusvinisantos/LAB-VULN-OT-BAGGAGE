#!/usr/bin/env python3
"""
============================================================================
 PLC SIMULADO - SISTEMA DE MANUSEIO DE BAGAGENS (OT)
 Cenario 2 - Laboratorio de estudos (Kali Linux)
 -> No projeto: plc/plc_server.py
============================================================================

ATENCAO / DISCLAIMER
--------------------
Simula um CLP (PLC) de esteiras de bagagem de aeroporto via Modbus TCP, de
forma DELIBERADAMENTE VULNERAVEL, para fins EXCLUSIVAMENTE educacionais em
laboratorio ISOLADO. Nunca conecte a redes reais.

FOCO: vulnerabilidades de OT/ICS (nao de aplicacao web). Elas refletem
fraquezas REAIS de sistemas de bagagem documentadas publicamente:
  - Protocolo Modbus sem autenticacao, sem criptografia e sem integridade
    -> permite leitura/escrita nao autorizada, injecao de comando falso e
       ataques de replay (nao ha numero de sequencia/timestamp).
  - Intertravamentos de seguranca (E-STOP) que podem ser anulados via
    escrita em registrador/coil -> "disabling safety interlocks".
  - Desvio de bagagem (redirecionar mala para outro voo) e bypass do
    scanner de raio-X (burlar a inspecao secundaria).
  - Injecao de dados falsos para enganar a HMI/SCADA sobre o estado real.
  - Comando de halt do controlador sem autorizacao -> negacao de servico.

Referencias: Dark Reading (4 Attack Scenarios), NCC Group, Armis, e
literatura academica sobre ataques Modbus (replay / false command injection).
Tecnicas correlatas no MITRE ATT&CK for ICS estao citadas em VULNERABILITIES.md.

----------------------------------------------------------------------------
MAPA DE MEMORIA
----------------------------------------------------------------------------
Holding Registers (FC03/FC06/FC16):
  HR[0]  CONVEYOR_SPEED      Velocidade da esteira (0-100 %)
  HR[1]  CONVEYOR_RUN        Esteira ligada(1)/parada(0)
  HR[2]  DIVERTER_1          Desviador 1 (0=reto,1=gate A,2=gate B)
  HR[3]  DIVERTER_2          Desviador 2 (0=reto,1=gate C,2=insp. secundaria)
  HR[4]  SCANNER_MODE        Raio-X: 0=off, 1=normal, 2=BYPASS
  HR[5]  EMERGENCY_STOP      E-STOP (1=acionado)
  HR[6]  BAG_COUNT           Contador de bagagens
  HR[7]  BAGS_TO_SECONDARY   Bagagens enviadas a inspecao secundaria
  HR[8]  MOTOR_TEMP          Temperatura do motor (C)
  HR[9]  SYSTEM_MODE         0=AUTO,1=MANUAL,2=MAINTENANCE
  HR[10] CONTROLLER_HALT     1=congela o controlador (DoS)
  HR[11] MAX_SPEED_LIMIT     Limite de seguranca de velocidade (rpm logico)
  HR[12] MOTOR_FAULT         1=motor em falha (queima por sobreaquecimento)

Coils (FC01/FC05):
  CO[0]  ALARM_HORN          Sirene de alarme
  CO[1]  GATE_A_LOCK         Trava do gate A
  CO[2]  MAINT_OVERRIDE      Override de manutencao (anula intertravamentos)
============================================================================
"""

import logging
import threading
import time
import random

from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusSlaveContext,
    ModbusServerContext,
)
from pymodbus.server import StartTcpServer

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [PLC] %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

# Indices dos registros
(CONVEYOR_SPEED, CONVEYOR_RUN, DIVERTER_1, DIVERTER_2, SCANNER_MODE,
 EMERGENCY_STOP, BAG_COUNT, BAGS_TO_SECONDARY, MOTOR_TEMP, SYSTEM_MODE,
 CONTROLLER_HALT, MAX_SPEED_LIMIT, MOTOR_FAULT) = range(13)

ALARM_HORN, GATE_A_LOCK, MAINT_OVERRIDE = 0, 1, 2


def build_context():
    hr_init = [
        60,   # CONVEYOR_SPEED
        1,    # CONVEYOR_RUN
        0,    # DIVERTER_1
        0,    # DIVERTER_2
        1,    # SCANNER_MODE = normal
        0,    # EMERGENCY_STOP
        0,    # BAG_COUNT
        0,    # BAGS_TO_SECONDARY
        35,   # MOTOR_TEMP
        0,    # SYSTEM_MODE = AUTO
        0,    # CONTROLLER_HALT
        80,   # MAX_SPEED_LIMIT (limite logico de seguranca)
        0,    # MOTOR_FAULT
    ] + [0] * 87

    co_init = [0, 1, 0] + [0] * 97

    store = ModbusSlaveContext(
        di=ModbusSequentialDataBlock(0, [0] * 100),
        co=ModbusSequentialDataBlock(0, co_init),
        hr=ModbusSequentialDataBlock(0, hr_init),
        ir=ModbusSequentialDataBlock(0, [0] * 100),
        zero_mode=True,
    )
    return ModbusServerContext(slaves=store, single=True)


def simulation_loop(context):
    """
    Loop de processo (fisica simplificada).

    VULNERABILIDADES DE PROCESSO (intencionais):
      * MAINT_OVERRIDE anula o E-STOP -> intertravamento de seguranca burlavel.
      * SCANNER_MODE=2 (BYPASS) -> bagagens passam sem inspecao secundaria.
      * MAX_SPEED_LIMIT e gravavel via Modbus -> remover o limite causa
        sobreaquecimento e falha fisica do motor (dano permanente).
      * Qualquer registrador pode receber valores falsos (ex.: MOTOR_TEMP,
        BAG_COUNT) que a HMI exibira como verdadeiros (injecao de dados falsos).
      * CONTROLLER_HALT=1 congela todo o controlador (negacao de servico).
    """
    sid = 0x00
    while True:
        time.sleep(1.0)
        hr = context[sid].getValues(3, 0, count=13)
        co = context[sid].getValues(1, 0, count=3)

        # DoS: comando de halt nao autorizado congela o processo.
        if hr[CONTROLLER_HALT] == 1:
            context[sid].setValues(1, ALARM_HORN, [1])
            log.warning("CONTROLLER_HALT ativo - processo congelado (DoS)")
            continue

        speed = hr[CONVEYOR_SPEED]
        running = hr[CONVEYOR_RUN]
        scanner = hr[SCANNER_MODE]
        estop = hr[EMERGENCY_STOP]
        bag_count = hr[BAG_COUNT]
        secondary = hr[BAGS_TO_SECONDARY]
        temp = hr[MOTOR_TEMP]
        speed_limit = hr[MAX_SPEED_LIMIT]
        fault = hr[MOTOR_FAULT]
        override = co[MAINT_OVERRIDE]

        # Falha permanente do motor (sobreaquecimento) - exige reset fisico.
        if fault == 1:
            running = 0
            speed = 0
            context[sid].setValues(1, ALARM_HORN, [1])

        # Intertravamento de seguranca: E-STOP deveria SEMPRE parar a esteira.
        # MAINT_OVERRIDE anula isso (falha de seguranca explorAvel).
        if estop == 1 and override == 0:
            running = 0
            speed = 0

        if running == 1 and speed > 0 and fault == 0:
            new_bags = max(1, speed // 20)
            bag_count = (bag_count + new_bags) & 0xFFFF

            # Em modo normal, fracao das malas vai a inspecao secundaria.
            # BYPASS (2) -> nenhuma inspecao (risco de seguranca).
            if scanner == 1 and random.random() < 0.15:
                secondary = (secondary + 1) & 0xFFFF

            # Aquecimento: acima do limite de seguranca, aquece muito mais rapido.
            if speed > speed_limit:
                temp = min(130, temp + 6)   # overspeed -> superaquece
            else:
                temp = min(95, temp + (speed // 50))

            # Sobreaquecimento critico -> queima do motor (dano fisico).
            if temp >= 125:
                fault = 1
        else:
            temp = max(30, temp - 1)

        context[sid].setValues(1, ALARM_HORN, [1 if (temp >= 90 or fault) else 0])

        hr[CONVEYOR_SPEED] = speed
        hr[CONVEYOR_RUN] = running
        hr[BAG_COUNT] = bag_count
        hr[BAGS_TO_SECONDARY] = secondary
        hr[MOTOR_TEMP] = temp
        hr[MOTOR_FAULT] = fault
        context[sid].setValues(3, 0, hr)

        log.info(
            "run=%s spd=%s lim=%s scan=%s estop=%s ovr=%s temp=%sC fault=%s bags=%s sec=%s",
            running, speed, speed_limit, scanner, estop, override, temp, fault,
            bag_count, secondary,
        )


def main():
    context = build_context()
    threading.Thread(target=simulation_loop, args=(context,), daemon=True).start()
    log.info("PLC de bagagens em 0.0.0.0:5020 (Modbus TCP, SEM autenticacao)")
    StartTcpServer(context=context, address=("0.0.0.0", 5020))


if __name__ == "__main__":
    main()
