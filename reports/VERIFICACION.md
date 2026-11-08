# Registro de verificación de E3.2

Fecha de revisión: 10 de noviembre de 2026, hora de Costa Rica. Los reportes JSON conservan timestamps UTC.

## Comprobaciones realizadas

| Verificación | Resultado |
| --- | --- |
| Suite automática de núcleo, almacenamiento y CLI | 12 pruebas correctas, 0 fallos. |
| Guion técnico reproducible | 11 escenarios correctos, 0 fallos; reporte en `technical-report.json`. |
| Instalación limpia con `npm ci` y archivo de bloqueo | Dependencias instaladas en 20,06 segundos en un directorio limpio de esta computadora. |
| Construcción desde instalación limpia | TypeScript y Vite completados. |
| Pruebas y demo desde instalación limpia | 12 pruebas y 11 escenarios correctos. |
| Emisión y recepción en navegador | Credencial real firmada, recibida y persistida. |
| Recarga de página | La identidad y la credencial se recuperaron de IndexedDB. |
| Verificación en navegador | Original válida; copia alterada rechazada; original revocada rechazada. |
| Formación integral | Acreditación cultural emitida, recibida y verificada. |
| Exportación/importación en móvil | Evidencia pública exportada e importada; resultado válido. |
| Cruce navegador → Node.js | La exportación real del navegador fue aceptada por CLI con confianza concedida explícitamente por parámetro. |
| Vista móvil | Revisada a 390 × 844; sin desbordamiento horizontal. |
| Diálogo y teclado | Guía abierta, diálogo accesible visible y cierre con Escape comprobados. |
| Salida pública | Revisión de `dist`: sin claves privadas serializadas ni archivos `.demo`. |

El empaquetado produce una advertencia de tamaño del bundle criptográfico (aproximadamente 170 KB comprimidos) y avisos informativos de directivas de React de la biblioteca de iconos; no impiden construir ni ejecutar el panel. No se ha realizado una auditoría completa WCAG, de seguridad o de interoperabilidad con carteras de terceros.

La instalación limpia se realizó en esta computadora, no en un segundo equipo físico. Se verificó el procedimiento con dependencias separadas de las usadas para desarrollar.

## Relación con los requisitos

- **RF-01:** recepción, almacenamiento y recuperación de una credencial; probado en navegador, IndexedDB y archivos.
- **RF-05:** emisión firmada con DID y ECDSA P-256.
- **RF-06:** firma, autorización, confianza, fechas y estado; rechazo por alteración y revocación.
- **RNF-01:** perfil acotado VCDM 2.0, DID Core y Bitstring Status List; no se afirma compatibilidad universal.
- **RNF-04:** algoritmos implementados mediante bibliotecas estándar; sin criptografía propia.

## Evidencias pendientes fuera de esta implementación

La demostración en vivo ante la contraparte y su aceptación escrita deben realizarse con el equipo del proyecto. Las pruebas con al menos cinco usuarios, el éxito ≥80 % y la trazabilidad de mejoras del prototipo **E3.1** no se consideran realizadas por estas pruebas técnicas.
