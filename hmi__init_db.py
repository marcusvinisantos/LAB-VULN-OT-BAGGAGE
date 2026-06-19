# (Removido na versao OT-focada do laboratorio.)
#
# A versao anterior usava um banco SQLite para autenticacao web. Como o foco
# do laboratorio passou a ser exclusivamente vulnerabilidades de OT/ICS
# (camada Modbus/PLC), a HMI nao usa mais banco de dados: o login e simples e
# os eventos ficam em memoria (ver hmi/app.py). Este arquivo nao e necessario.
