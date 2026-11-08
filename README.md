# My Wallet - Prueba de Concepto Tecnica

A continuacion se detalla la instalacion y funcionamiento de la prueba de concepto de credenciales verificables para MyWallet. 
Esta prueba de concepto se enfoca en la emision y firma de una credencial con un formato MyWallet, la creacion de la credencial como un archivo y un metodo simple de almacenamiento en disco, y finalmente la verificacion de una credencial, incluyendo su revocacion por medio de consulta de un servidor web.

Debido a la naturaleza de la prueba, se ofrece una interfaz de comandos simple para interactuar. Esta prueba esta diseñada para plataformas desktop como Windows o Linux.

El [prototipo E3.1 de Figma](https://www.figma.com/design/gHR4b5UDYNlGZIFtyOxsrA/My-Wallet---Prototipo-E3.1?node-id=0-1) se mantiene separado. Este repositorio implementa E3.2; no acredita las pruebas de usabilidad de E3.1.

## Guia de instalacion:

Requisitos: 
- Terminal de comandos (Windows cmd, git bash, etc.) y un navegador de archivos.
- Node.js 24 LTS (https://nodejs.org/en/download)
- Package manager `npm` para node, incluido en distribuciones oficiales de Node.js
- Un navegador actualizado (Chrome, Firefox, etc.)
- Conexión a Internet para instalar dependencias.

Desde la carpeta que contiene este README, se debe abrir una terminal de comandos.
- En windows: `win + r`, y escribir `cmd`. Tambien se puede buscar `cmd` en la barra de busqueda.
- Git bash: Buscando `git bash` en la barra de busqueda.
- Linux: `ctrl + alt + t`.

Es posible que sea necesario ubicar la carpeta manualmente con el siguiente comando:
```sh
cd "ruta/a/la/carpeta"
```

Seguidamente, se instalan las dependencias:

```sh
npm install
npm test
npm run demo
```

Se puede observar un suite de pruebas del comportamiento del prototipo, al finalizar esta inicializacion, se puede proceder a la prueba del cli (Interfaz de linea de comandos).

## Interfaz de linea de comandos

Los comandos usan la carpeta `.demo/` por defecto. Para aislar un ensayo, es posible agregar `--dir <ruta>` a cada comando.

### Generacion de una credencial
Crea una nueva credencial usando un template, para esta prueba, se permiten los tipos `cultural` o `tecnica`.

El resultado de este comando es visible en `.demo/credential.json`, donde se visualiza una credencial verificable valida que puede ser almacenada.
```sh
npm run cli -- issue --template cultural
```

### Recibir una credencial y verificarla
Recibe y guarda la credencial, se procesa que su estructura este correcta, y tomando el archivo proveido por --status, es posible revisar su validez ([mas informacion](#estado-de-credenciales)).

El resultado de esta prueba es un archivo JSON visible en la linea de comandos, que describe todas las pruebas de verficacion de la credencial y su estado.
```sh
npm run cli -- receive --file .demo/credential.json --status .demo/status.json
```
O, alternativamente:
```sh
npm run cli -- verify --file .demo/credential.json --status .demo/status.json
```


### Revocar una credencial
Revoca el estado de esta credencial.

Despues de correr el comando que utiliza `revoke`, es posible volver a verificar la credencial y visualizar que efectivamente la ultima prueba falla.
```sh
npm run cli -- revoke --file .demo/credential.json
npm run cli -- verify --file .demo/credential.json --status .demo/status.json
```

## Estado de credenciales
La infraestructura de MyWallet se apega al estandard de BitstringStatusList, lo que le permite mantener la privacidad de un poseedor ante instituciones que proveen su credencial.

Esto se realiza por medio de la combinacion de los estados de multiples credenciales en un mismo documento, que es proveido por un servidor web (este documento tiene una estructura similar a `.demo/status.json`). La privacidad se asegura ya que el proveedor de este documento no puede saber a cual de todos los credenciales se consulta especificamente.

Para ver una prueba de este servidor web que provee un documento de estado, se puede ejecutar el siguiente comando:

```sh
npm run cli -- serve
```

El servidor esta disponible en http://127.0.0.1:4318/status/list. Considere que este servidor es local y solo esta disponible en la computadora que lo ejecuta.

Notese que en esta pagina, se observa un documento de texto JSON con un parametro `encodedList`. Esta es una larga lista de estados binarios, en la cual esta escondido el estado de la credencial actual.

Al finalizar la prueba, este servidor puede ser clausurado utilizando `ctrl + c` en la linea de comandos que lo abrio.


## Evidencias y trazabilidad

`npm run demo` genera un reporte JSON con fecha, version de Node, dependencias fijadas, perfil, requisitos, resultados esperados, resultados obtenidos y resumen. 

Se puede observar a continuacion la apegacion a los siguientes requisitos correspondientes al entregable 3.

| Requisito | Evidencia |
| --- | --- |
| RF-01 | Recepción validada, almacenamiento local y recuperación; prueba de IndexedDB y prueba del navegador tras recarga. |
| RF-05 | Credencial firmada, DID del emisor y suite verificables en JSON. |
| RF-06 | Aceptación de original; rechazo de alteración y revocación; rechazo de listas manipuladas, ajenas o ausentes. |
| RNF-01 | Modelo VCDM 2.0, resolución DID y lista de estado del perfil documentado. |
| RNF-04 | ECDSA P-256 mediante bibliotecas mantenidas; exportación y publicación sin claves serializadas. |


## Referencias técnicas

- [W3C VCDM 2.0](https://www.w3.org/TR/vc-data-model-2.0/)
- [W3C DID Core](https://www.w3.org/TR/did-core/)
- [W3C Data Integrity ECDSA Cryptosuites](https://www.w3.org/TR/vc-di-ecdsa/)
- [W3C Bitstring Status List](https://www.w3.org/TR/vc-bitstring-status-list/)
- [Digital Bazaar: implementación de la suite](https://github.com/digitalbazaar/ecdsa-rdfc-2019-cryptosuite)
