# Laboratorio Web de Cifrado César y Atbash

Aplicación web educativa para cifrar y descifrar oraciones usando los métodos clásicos **César** y **Atbash** con un conjunto de caracteres personalizado.

El proyecto fue desarrollado como una aplicación estática profesional, sin backend ni dependencias externas, para que pueda publicarse de forma gratuita en **GitHub Pages** y revisarse directamente desde pantalla.

## Funciones principales

- Ingreso de un conjunto de caracteres personalizado.
- Validación de caracteres repetidos en la base.
- Cifrado César con módulo o desplazamiento configurable.
- Cifrado Atbash por inversión del conjunto base.
- Descifrado automático:
  - Prueba todos los módulos César posibles.
  - Prueba Atbash.
  - Puntúa los resultados mediante heurísticas de frecuencia y legibilidad en español.
  - Muestra método detectado, módulo estimado y nivel de confianza.
- Interfaz responsiva y clara.
- Código comentado para revisión académica digital.

## Archivos del proyecto

```text
cifrado-cesar-atbash/
├── index.html   # Estructura de la aplicación web
├── styles.css   # Diseño visual y responsivo
├── script.js    # Lógica criptográfica y detección automática
├── README.md    # Documentación del proyecto
└── .nojekyll    # Evita procesamiento innecesario de Jekyll en GitHub Pages
```

## Cómo funciona el cifrado César

El cifrado César desplaza cada carácter dentro del conjunto base.

Si la base es:

```text
ABCDE
```

Y el módulo es `2`, entonces:

```text
A → C
B → D
C → E
D → A
E → B
```

La fórmula usada es:

```text
nueva_posición = (posición_original + módulo) mod tamaño_de_la_base
```

## Cómo funciona Atbash

Atbash invierte el conjunto base.

Si la base es:

```text
ABCDE
```

Entonces:

```text
A → E
B → D
C → C
D → B
E → A
```

Atbash no usa módulo. La misma operación sirve para cifrar y descifrar.

## Cómo funciona el descifrado automático

El sistema no recibe el método ni el módulo de parte del usuario en modo descifrado. En su lugar:

1. Genera todos los posibles descifrados César.
2. Genera el posible descifrado Atbash.
3. Puntúa cada resultado buscando patrones lingüísticos del español:
   - palabras frecuentes,
   - fragmentos comunes,
   - proporción de vocales,
   - proporción de espacios,
   - frecuencia aproximada de letras.
4. Selecciona el resultado con mejor puntuación.
5. Reporta un nivel de confianza: alta, media o baja.

Importante: la detección automática no puede ser perfecta en textos demasiado cortos o aleatorios. Por eso se muestra una confianza estimada.

## Seguridad

César y Atbash son métodos históricos de sustitución simple. No deben usarse para proteger datos reales porque pueden romperse por fuerza bruta, análisis de frecuencia o reconocimiento de patrones.

Esta aplicación tiene fines académicos y demostrativos.

## Publicación gratuita en GitHub Pages

Este proyecto es compatible con GitHub Pages porque está compuesto únicamente por archivos estáticos: HTML, CSS y JavaScript.

Pasos generales:

1. Crear un repositorio público en GitHub.
2. Subir estos archivos al repositorio.
3. Entrar a **Settings**.
4. Entrar a **Pages**.
5. En **Build and deployment**, seleccionar:
   - Source: `Deploy from a branch`
   - Branch: `main`
   - Folder: `/root`
6. Guardar.
7. Esperar a que GitHub genere el enlace del sitio.

El enlace del código será la URL del repositorio.
El enlace del programa será la URL generada por GitHub Pages.
