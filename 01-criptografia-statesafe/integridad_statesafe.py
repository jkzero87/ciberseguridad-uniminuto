"""
State Safe Bank - Aseguramiento de la integridad de datos
----------------------------------------------------------
Demuestra tres capas criptograficas de integridad sobre un registro
de transaccion bancaria simulado:

    1. SHA-256        -> huella digital (integridad basica)
    2. HMAC-SHA256    -> integridad + autenticacion (clave secreta)
    3. Ed25519        -> firma digital (integridad + autenticacion + no repudio)

Autor: Juan Carlos
Curso: Seguridad en el Desarrollo de Software
"""

import hashlib
import hmac
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature


# ----------------------------------------------------------------------
# Dato a proteger: una transaccion bancaria simulada
# ----------------------------------------------------------------------
transaccion = {
    "id_transaccion": "TXN-2026-0001",
    "cuenta_origen": "1234567890",
    "cuenta_destino": "0987654321",
    "monto": 1500000,
    "moneda": "COP",
    "fecha": "2026-06-15T10:30:00",
}

# Serializamos a bytes de forma determinista (sort_keys garantiza
# el mismo orden siempre -> misma huella siempre para el mismo dato)
mensaje = json.dumps(transaccion, sort_keys=True).encode("utf-8")

print("=" * 70)
print("REGISTRO DE TRANSACCION A PROTEGER")
print("=" * 70)
print(json.dumps(transaccion, indent=2, ensure_ascii=False))
print()


# ----------------------------------------------------------------------
# CAPA 1 - SHA-256 (funcion hash)
# Detecta cualquier alteracion accidental del dato.
# ----------------------------------------------------------------------
print("=" * 70)
print("CAPA 1 - SHA-256 (integridad basica)")
print("=" * 70)
huella = hashlib.sha256(mensaje).hexdigest()
print(f"Huella SHA-256: {huella}")
print(f"Longitud: {len(huella)} caracteres hex ({len(huella) * 4} bits)")
print()


# ----------------------------------------------------------------------
# CAPA 2 - HMAC-SHA256 (integridad + autenticacion)
# Solo quien posee la clave secreta puede generar o verificar el codigo.
# Frena alteraciones MALICIOSAS, no solo accidentales.
# ----------------------------------------------------------------------
print("=" * 70)
print("CAPA 2 - HMAC-SHA256 (integridad + autenticacion)")
print("=" * 70)
clave_secreta = b"clave_compartida_banco_2026"  # en produccion: gestor de claves
codigo_hmac = hmac.new(clave_secreta, mensaje, hashlib.sha256).hexdigest()
print(f"HMAC-SHA256: {codigo_hmac}")

# Verificacion del lado receptor
codigo_verificacion = hmac.new(clave_secreta, mensaje, hashlib.sha256).hexdigest()
# compare_digest evita ataques de temporizado (timing attacks)
hmac_valido = hmac.compare_digest(codigo_hmac, codigo_verificacion)
print(f"Verificacion HMAC: {'VALIDO' if hmac_valido else 'INVALIDO'}")
print()


# ----------------------------------------------------------------------
# CAPA 3 - Ed25519 (firma digital: integridad + autenticacion + no repudio)
# El banco firma con su clave privada; cualquiera verifica con la publica.
# ----------------------------------------------------------------------
print("=" * 70)
print("CAPA 3 - Ed25519 (firma digital)")
print("=" * 70)
clave_privada = Ed25519PrivateKey.generate()
clave_publica = clave_privada.public_key()

firma = clave_privada.sign(mensaje)
print(f"Firma (hex): {firma.hex()}")

# Verificacion con la clave publica
try:
    clave_publica.verify(firma, mensaje)
    print("Verificacion de firma: VALIDA - el dato es autentico e integro")
except InvalidSignature:
    print("Verificacion de firma: INVALIDA")
print()


# ----------------------------------------------------------------------
# PRUEBA DE DETECCION DE ALTERACION
# Simulamos a un atacante que cambia el monto de 1.500.000 a 15.000.000
# ----------------------------------------------------------------------
print("=" * 70)
print("PRUEBA: deteccion de manipulacion (ataque simulado)")
print("=" * 70)
transaccion_alterada = dict(transaccion)
transaccion_alterada["monto"] = 15000000  # el atacante anade un cero
mensaje_alterado = json.dumps(transaccion_alterada, sort_keys=True).encode("utf-8")

print(f"Monto original:  {transaccion['monto']:,} COP")
print(f"Monto alterado:  {transaccion_alterada['monto']:,} COP")
print()

# 1. SHA-256 detecta el cambio
huella_alterada = hashlib.sha256(mensaje_alterado).hexdigest()
if huella != huella_alterada:
    print(f"SHA-256 coincide: False  -> alteracion detectada")

# 2. HMAC detecta el cambio
hmac_alterado = hmac.new(clave_secreta, mensaje_alterado, hashlib.sha256).hexdigest()
print(f"HMAC coincide:    {hmac.compare_digest(codigo_hmac, hmac_alterado)}  -> alteracion detectada")

# 3. La firma Ed25519 rechaza el dato alterado
try:
    clave_publica.verify(firma, mensaje_alterado)
    print("Firma Ed25519:    VALIDA (no deberia pasar)")
except InvalidSignature:
    print("Firma Ed25519:    RECHAZADA -> alteracion detectada")

print()
print("=" * 70)
print("CONCLUSION: las tres capas detectan la manipulacion del monto.")
print("=" * 70)