#!/usr/bin/env python3
"""
============================================================================
 HMI / SUPERVISORIO - SISTEMA DE BAGAGENS (OT)
 Cenario 2 - Laboratorio de estudos (Kali Linux)
 -> No projeto: hmi/app.py
============================================================================

PAPEL NESTE LAB
---------------
Esta HMI e um supervisorio "normal" (estilo SCADA) que apenas le e escreve
registros do PLC via Modbus. As VULNERABILIDADES DESTE LABORATORIO ESTAO NA
CAMADA OT (protocolo Modbus / logica do PLC), NAO nesta aplicacao web.

A HMI serve a dois propositos didaticos:
  1) Mostrar o estado do processo a um operador.
  2) Ser a VITIMA dos ataques OT: ela confia cegamente nos valores lidos do
     PLC, entao quando um atacante injeta dados falsos via Modbus, o operador
     ve um estado FALSO (ver attacks/ot_exploits.py -> false-data).

Por isso o codigo web aqui e intencionalmente simples e direto.
============================================================================
"""

import os
import datetime
from collections import deque

from flask import Flask, request, redirect, url_for, render_template, session
from pymodbus.client import ModbusTcpClient

PLC_HOST = os.environ.get("PLC_HOST", "127.0.0.1")
PLC_PORT = int(os.environ.get("PLC_PORT", "5020"))

app = Flask(__name__)
app.secret_key = os.environ.get("HMI_SECRET", os.urandom(16).hex())

# Login simples de operador (o foco do lab nao e auth web).
OPERATORS = {"operador": "operador"}

# Log de eventos em memoria (sem banco; mantem o lab leve).
EVENTS = deque(maxlen=200)

REG = {
    "speed": 0, "run": 1, "div1": 2, "div2": 3, "scanner": 4, "estop": 5,
    "bags": 6, "secondary": 7, "temp": 8, "mode": 9, "halt": 10,
    "speed_limit": 11, "fault": 12,
}
COIL = {"alarm": 0, "gate_a_lock": 1, "maint_override": 2}


def log_event(user, action):
    EVENTS.appendleft(
        {"ts": datetime.datetime.now().isoformat(timespec="seconds"),
         "user": user, "action": action}
    )


def plc():
    return ModbusTcpClient(PLC_HOST, port=PLC_PORT, timeout=2)


def read_state():
    c = plc()
    state = {}
    try:
        if c.connect():
            rr = c.read_holding_registers(0, count=13)
            cc = c.read_coils(0, count=3)
            if not rr.isError():
                r = rr.registers
                state.update({
                    "speed": r[0], "run": r[1], "div1": r[2], "div2": r[3],
                    "scanner": r[4], "estop": r[5], "bags": r[6],
                    "secondary": r[7], "temp": r[8], "mode": r[9],
                    "halt": r[10], "speed_limit": r[11], "fault": r[12],
                })
            if cc and not cc.isError():
                state["alarm"] = int(cc.bits[0])
                state["gate_a_lock"] = int(cc.bits[1])
                state["maint_override"] = int(cc.bits[2])
    except Exception as e:
        state["error"] = str(e)
    finally:
        c.close()
    return state


def write_register(addr, value):
    c = plc()
    try:
        if c.connect():
            c.write_register(addr, int(value))
    finally:
        c.close()


def write_coil(addr, value):
    c = plc()
    try:
        if c.connect():
            c.write_coil(addr, bool(int(value)))
    finally:
        c.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if OPERATORS.get(u) == p:
            session["user"] = u
            log_event(u, "login OK")
            return redirect(url_for("dashboard"))
        error = "Credenciais invalidas."
        log_event(u, "login FALHOU")
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", state=read_state(), user=session["user"])


@app.route("/control", methods=["POST"])
def control():
    if "user" not in session:
        return redirect(url_for("login"))
    action = request.form.get("action")
    value = request.form.get("value", "0")
    reg_actions = {
        "speed": REG["speed"], "run": REG["run"], "scanner": REG["scanner"],
        "estop": REG["estop"], "diverter1": REG["div1"], "diverter2": REG["div2"],
    }
    coil_actions = {
        "maint_override": COIL["maint_override"], "gate_a_lock": COIL["gate_a_lock"],
    }
    if action in reg_actions:
        write_register(reg_actions[action], value)
    elif action in coil_actions:
        write_coil(coil_actions[action], value)
    log_event(session["user"], "control %s=%s" % (action, value))
    return redirect(url_for("dashboard"))


@app.route("/logs")
def logs():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("logs.html", rows=list(EVENTS))


if __name__ == "__main__":
    # debug=False: a superficie de estudo e a OT, nao a web.
    app.run(host="0.0.0.0", port=8080, debug=False)
