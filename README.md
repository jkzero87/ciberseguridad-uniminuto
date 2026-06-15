# Ciberseguridad — UNIMINUTO

Repositorio de las actividades del curso de Seguridad en el Desarrollo de
Software. Cada carpeta corresponde a una actividad del periodo.

**Autor:** Juan
**Programa:** Ingeniería de Software — UNIMINUTO

---

## 01 — Criptografía: aseguramiento de la integridad de datos (Caso State Safe Bank)

Solución en Python que demuestra tres capas criptográficas para asegurar la
integridad de un registro de transacción bancaria, según los requisitos del
caso State Safe Bank.

### Capas implementadas

1. **SHA-256** — función hash que detecta cualquier alteración del dato.
2. **HMAC-SHA256** — añade una clave secreta; detecta alteraciones
   maliciosas, no solo accidentales.
3. **Ed25519** — firma digital que aporta integridad, autenticación y no
   repudio. Se eligió sobre RSA por su mayor rendimiento y menor tamaño de
   clave, alineado con el requisito de eficiencia del caso.

El script incluye una prueba de manipulación: altera el monto de la
transacción y verifica que las tres capas detectan el cambio.

### ¿Por qué hay dos versiones?

- **`integridad_statesafe.py`** — Primera versión, de estructura lineal.
  Todo el flujo se ejecuta de arriba abajo en un solo bloque. Sirve para
  seguir la lógica paso a paso de forma directa.

- **`integridad_statesafe_v2.py`** — Versión refactorizada. La lógica se
  separó en funciones reutilizables (`calcular_sha256`, `calcular_hmac`,
  `verificar_firma`, etc.), aislando el cálculo de la presentación. Cada
  función calcula y devuelve un valor; la impresión vive aparte en `main()`.
  Esta versión aplica el principio de separación de responsabilidades y es
  más fácil de reutilizar y mantener.

Se conservan ambas de forma intencional para documentar la evolución del
código: de una solución funcional pero acoplada, a una modular y
profesional. Ambas producen exactamente la misma salida y los mismos
resultados criptográficos.

### Requisitos
python >= 3.12

cryptography

### Ejecución

```bash
uv venv
source .venv/bin/activate
uv pip install cryptography
python integridad_statesafe_v2.py
```