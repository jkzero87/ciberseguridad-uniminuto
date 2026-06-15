"""
State Safe Bank - Aseguramiento de la integridad de datos (version modular)
---------------------------------------------------------------------------
Misma funcionalidad que la version 1, pero con la logica separada en
funciones reutilizables. Cada funcion CALCULA y DEVUELVE un valor;
la presentacion (print) vive aparte, en main().

    1. SHA-256        -> huella digital (integridad basica)
    2. HMAC-SHA256    -> integridad + autenticacion (clave secreta)
    3. Ed25519        -> firma digital (integridad + autenticacion + no repudio)

Autor: Juan
Curso: Seguridad en el Desarrollo de Software
"""

import hashlib
import hmac
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature


# ----------------------------------------------------------------------
# FUNCIONES DE LOGICA: cada una calcula y devuelve, no imprime.
# ----------------------------------------------------------------------

def serializar(registro):
    """Convierte un diccionario en bytes de forma determinista."""
    return json.dumps(registro, sort_keys=True).encode("utf-8")


def calcular_sha256(mensaje):
    """Devuelve la huella SHA-256 en hexadecimal."""
    return hashlib.sha256(mensaje).hexdigest()


def calcular_hmac(clave, mensaje):
    """Devuelve el codigo HMAC-SHA256 en hexadecimal."""
    return hmac.new(clave, mensaje, hashlib.sha256).hexdigest()


def verificar_hmac(clave, mensaje, codigo_esperado):
    """Devuelve True si el HMAC del mensaje coincide con el esperado."""
    codigo_actual = calcular_hmac(clave, mensaje)
    return hmac.compare_digest(codigo_actual, codigo_esperado)


def firmar(clave_privada, mensaje):
    """Devuelve la firma Ed25519 del mensaje."""
    return clave_privada.sign(mensaje)


def verificar_firma(clave_publica, firma, mensaje):
    """Devuelve True si la firma es valida para el mensaje, False si no."""
    try:
        clave_publica.verify(firma, mensaje)
        return True
    except InvalidSignature:
        return False


# ----------------------------------------------------------------------
# PRESENTACION: aqui se usan las funciones de arriba y se imprime.
# ----------------------------------------------------------------------

def main():
    transaccion = {
        "id_transaccion": "TXN-2026-0001",
        "cuenta_origen": "1234567890",
        "cuenta_destino": "0987654321",
        "monto": 1500000,
        "moneda": "COP",
        "fecha": "2026-06-15T10:30:00",
    }

    mensaje = serializar(transaccion)
    clave_secreta = b"clave_compartida_banco_2026"
    clave_privada = Ed25519PrivateKey.generate()
    clave_publica = clave_privada.public_key()

    print("=" * 70)
    print("REGISTRO DE TRANSACCION A PROTEGER")
    print("=" * 70)
    print(json.dumps(transaccion, indent=2, ensure_ascii=False))
    print()

    # CAPA 1
    huella = calcular_sha256(mensaje)
    print("=" * 70)
    print("CAPA 1 - SHA-256 (integridad basica)")
    print("=" * 70)
    print(f"Huella SHA-256: {huella}")
    print(f"Longitud: {len(huella)} caracteres hex ({len(huella) * 4} bits)")
    print()

    # CAPA 2
    codigo_hmac = calcular_hmac(clave_secreta, mensaje)
    hmac_valido = verificar_hmac(clave_secreta, mensaje, codigo_hmac)
    print("=" * 70)
    print("CAPA 2 - HMAC-SHA256 (integridad + autenticacion)")
    print("=" * 70)
    print(f"HMAC-SHA256: {codigo_hmac}")
    print(f"Verificacion HMAC: {'VALIDO' if hmac_valido else 'INVALIDO'}")
    print()

    # CAPA 3
    firma = firmar(clave_privada, mensaje)
    firma_valida = verificar_firma(clave_publica, firma, mensaje)
    print("=" * 70)
    print("CAPA 3 - Ed25519 (firma digital)")
    print("=" * 70)
    print(f"Firma (hex): {firma.hex()}")
    estado = "VALIDA - el dato es autentico e integro" if firma_valida else "INVALIDA"
    print(f"Verificacion de firma: {estado}")
    print()

    # PRUEBA DE ATAQUE
    transaccion_alterada = dict(transaccion)
    transaccion_alterada["monto"] = 15000000
    mensaje_alterado = serializar(transaccion_alterada)

    print("=" * 70)
    print("PRUEBA: deteccion de manipulacion (ataque simulado)")
    print("=" * 70)
    print(f"Monto original:  {transaccion['monto']:,} COP")
    print(f"Monto alterado:  {transaccion_alterada['monto']:,} COP")
    print()

    sha_coincide = (huella == calcular_sha256(mensaje_alterado))
    hmac_coincide = verificar_hmac(clave_secreta, mensaje_alterado, codigo_hmac)
    firma_coincide = verificar_firma(clave_publica, firma, mensaje_alterado)

    print(f"SHA-256 coincide: {sha_coincide}  -> alteracion detectada")
    print(f"HMAC coincide:    {hmac_coincide}  -> alteracion detectada")
    estado_firma = "VALIDA (no deberia pasar)" if firma_coincide else "RECHAZADA -> alteracion detectada"
    print(f"Firma Ed25519:    {estado_firma}")
    print()
    print("=" * 70)
    print("CONCLUSION: las tres capas detectan la manipulacion del monto.")
    print("=" * 70)


# ----------------------------------------------------------------------
# Punto de entrada: solo se ejecuta si corres este archivo directamente.
# ----------------------------------------------------------------------
if __name__ == "__main__":
    main()