/*
  Laboratorio Web de Cifrado César y Atbash
  -------------------------------------------------------------
  Este archivo contiene toda la lógica de la aplicación:
  1. Validación del conjunto de caracteres personalizado.
  2. Cifrado César con módulo seleccionable por el usuario.
  3. Cifrado Atbash usando inversión del conjunto base.
  4. Descifrado automático mediante generación de candidatos y puntuación lingüística.

  Decisión técnica importante:
  La aplicación no usa librerías externas ni backend. Esto permite publicarla como sitio
  estático gratuito en GitHub Pages y facilita que el código sea revisado en pantalla.
*/

// Base sugerida para textos comunes en español. El usuario puede modificarla libremente.
const SPANISH_CHARSET = "ABCDEFGHIJKLMNÑOPQRSTUVWXYZabcdefghijklmnñopqrstuvwxyzÁÉÍÓÚÜáéíóúü0123456789 .,;:¿?¡!()[]{}\"'\n-_/\\@#$%&*+=<>";

// Palabras frecuentes y patrones del español usados para evaluar candidatos descifrados.
// No se usan como una clave secreta; solo sirven como heurística de criptoanálisis educativo.
const COMMON_WORDS = [
  [" de ", 10], [" la ", 9], [" el ", 9], [" que ", 11], [" en ", 8], [" y ", 7],
  [" a ", 6], [" los ", 8], [" las ", 8], [" un ", 6], [" una ", 7], [" para ", 9],
  [" con ", 8], [" por ", 7], [" del ", 8], [" al ", 6], [" es ", 7], [" no ", 6],
  [" se ", 7], [" su ", 5], [" como ", 7], [" mas ", 5], [" pero ", 7], [" si ", 5],
  [" este ", 6], [" esta ", 6], [" son ", 6], [" fue ", 5], [" texto ", 6],
  [" cifrado ", 8], [" mensaje ", 7], [" informacion ", 8], [" seguridad ", 8]
];

const COMMON_FRAGMENTS = [
  ["que", 4], ["ent", 2], ["ion", 3], ["cion", 4], ["ado", 2], ["ada", 2],
  ["con", 3], ["est", 3], ["los", 2], ["las", 2], ["del", 2], ["para", 4],
  ["mente", 4], ["acion", 5], ["crip", 4], ["seg", 2]
];

const EXPECTED_SPANISH_FREQUENCY = {
  a: 12.53, b: 1.42, c: 4.68, d: 5.86, e: 13.68, f: 0.69, g: 1.01, h: 0.70,
  i: 6.25, j: 0.44, k: 0.02, l: 4.97, m: 3.15, n: 6.71, ñ: 0.31, o: 8.68,
  p: 2.51, q: 0.88, r: 6.87, s: 7.98, t: 4.63, u: 3.93, v: 0.90, w: 0.01,
  x: 0.22, y: 0.90, z: 0.52
};

const dom = {
  form: document.getElementById("cipherForm"),
  charsetInput: document.getElementById("charsetInput"),
  charsetStatus: document.getElementById("charsetStatus"),
  loadSpanishSet: document.getElementById("loadSpanishSet"),
  clearCharset: document.getElementById("clearCharset"),
  encryptOptions: document.getElementById("encryptOptions"),
  shiftGroup: document.getElementById("shiftGroup"),
  shiftInput: document.getElementById("shiftInput"),
  messageInput: document.getElementById("messageInput"),
  resultOutput: document.getElementById("resultOutput"),
  resultMeta: document.getElementById("resultMeta"),
  analysisDetails: document.getElementById("analysisDetails"),
  copyResult: document.getElementById("copyResult"),
  resetForm: document.getElementById("resetForm")
};

/**
 * Normaliza un número con aritmética modular.
 * En JavaScript, el operador % conserva el signo negativo, por eso se usa esta fórmula.
 *
 * @param {number} value - Número que se desea normalizar.
 * @param {number} modulo - Tamaño del conjunto base.
 * @returns {number} Número entre 0 y modulo - 1.
 */
function mod(value, modulo) {
  return ((value % modulo) + modulo) % modulo;
}

/**
 * Divide el conjunto de caracteres en símbolos individuales.
 * Array.from permite manejar mejor caracteres Unicode que ocupan más de una unidad UTF-16.
 *
 * @param {string} rawCharset - Texto ingresado como conjunto base.
 * @returns {string[]} Arreglo de caracteres.
 */
function toCharacterArray(rawCharset) {
  return Array.from(rawCharset.replace(/\r\n/g, "\n"));
}

/**
 * Valida el conjunto base. No se eliminan espacios al inicio o al final porque el espacio
 * puede ser un carácter legítimo dentro del alfabeto definido por el docente.
 *
 * @param {string} rawCharset - Conjunto base ingresado por el usuario.
 * @returns {{ok: boolean, chars: string[], message: string}}
 */
function validateCharset(rawCharset) {
  const chars = toCharacterArray(rawCharset);

  if (chars.length < 2) {
    return {
      ok: false,
      chars,
      message: "El conjunto base debe tener al menos 2 caracteres diferentes."
    };
  }

  const seen = new Set();
  const duplicates = new Set();

  for (const char of chars) {
    if (seen.has(char)) duplicates.add(char === "\n" ? "salto de línea" : char);
    seen.add(char);
  }

  if (duplicates.size > 0) {
    return {
      ok: false,
      chars,
      message: `Hay caracteres repetidos en la base: ${Array.from(duplicates).join(", ")}. Elimina duplicados para evitar ambigüedad.`
    };
  }

  return {
    ok: true,
    chars,
    message: `Base válida: ${chars.length} caracteres únicos.`
  };
}

/**
 * Crea un mapa carácter -> posición para buscar cada símbolo en tiempo constante.
 * Esto mejora claridad y rendimiento cuando se procesan textos largos.
 *
 * @param {string[]} chars - Conjunto base como arreglo.
 * @returns {Map<string, number>}
 */
function buildIndexMap(chars) {
  const map = new Map();
  chars.forEach((char, index) => map.set(char, index));
  return map;
}

/**
 * Aplica el cifrado César. La misma función sirve para descifrar usando un desplazamiento negativo.
 * Caracteres no incluidos en la base se conservan intactos para no destruir información.
 *
 * @param {string} text - Texto de entrada.
 * @param {string[]} chars - Conjunto base validado.
 * @param {number} shift - Módulo o desplazamiento.
 * @returns {string} Texto transformado.
 */
function transformCaesar(text, chars, shift) {
  const indexMap = buildIndexMap(chars);
  const normalizedShift = mod(shift, chars.length);

  return Array.from(text).map((char) => {
    if (!indexMap.has(char)) return char;
    const currentIndex = indexMap.get(char);
    const newIndex = mod(currentIndex + normalizedShift, chars.length);
    return chars[newIndex];
  }).join("");
}

/**
 * Aplica Atbash. La operación de cifrado y descifrado es idéntica porque invertir dos veces
 * regresa al texto original.
 *
 * @param {string} text - Texto de entrada.
 * @param {string[]} chars - Conjunto base validado.
 * @returns {string} Texto transformado.
 */
function transformAtbash(text, chars) {
  const indexMap = buildIndexMap(chars);
  const lastIndex = chars.length - 1;

  return Array.from(text).map((char) => {
    if (!indexMap.has(char)) return char;
    const currentIndex = indexMap.get(char);
    return chars[lastIndex - currentIndex];
  }).join("");
}

/**
 * Normaliza texto para el análisis lingüístico: minúsculas, sin acentos combinados y
 * con espacios de apoyo al inicio y al final para detectar palabras frecuentes.
 * Se conserva la ñ porque tiene valor lingüístico en español.
 *
 * @param {string} text - Texto que se desea analizar.
 * @returns {string}
 */
function normalizeForSpanishAnalysis(text) {
  return ` ${text.toLowerCase()
    .normalize("NFD")
    .replace(/[\u0301\u0308]/g, "")
    .replace(/[^a-zñ0-9\s.,;:¿?¡!]/g, " ")
    .replace(/\s+/g, " ")
    .trim()} `;
}

/**
 * Calcula una puntuación aproximada de legibilidad en español.
 * Esta función no promete certeza absoluta: usa heurísticas similares al principio de
 * análisis de frecuencias iniciado históricamente por Al-Kindi.
 *
 * @param {string} text - Posible texto descifrado.
 * @returns {number} Puntuación: valores más altos indican texto más probable.
 */
function scoreSpanishPlaintext(text) {
  const normalized = normalizeForSpanishAnalysis(text);
  const compact = normalized.replace(/\s+/g, "");
  const letters = Array.from(compact).filter((char) => /[a-zñ]/.test(char));
  const length = Math.max(text.length, 1);
  let score = 0;

  // Recompensa palabras comunes completas. Esto ayuda cuando el mensaje es una oración real.
  for (const [word, weight] of COMMON_WORDS) {
    const matches = normalized.split(word).length - 1;
    score += matches * weight;
  }

  // Recompensa fragmentos frecuentes para mensajes cortos donde quizá no hay muchas palabras completas.
  for (const [fragment, weight] of COMMON_FRAGMENTS) {
    const matches = compact.split(fragment).length - 1;
    score += matches * weight;
  }

  // Relación de vocales: el español suele tener muchas vocales. Se premian proporciones razonables.
  if (letters.length > 0) {
    const vowels = letters.filter((char) => "aeiou".includes(char)).length;
    const vowelRatio = vowels / letters.length;
    const distanceFromExpected = Math.abs(vowelRatio - 0.45);
    score += Math.max(0, 18 - distanceFromExpected * 70);
  }

  // Relación de espacios: una oración normal contiene separación entre palabras.
  const spaces = Array.from(text).filter((char) => /\s/.test(char)).length;
  const spaceRatio = spaces / length;
  if (spaceRatio > 0.08 && spaceRatio < 0.28) score += 12;
  if (spaceRatio > 0.35) score -= 10;

  // Penaliza cadenas con muchos símbolos raros respecto a letras y espacios.
  const readableChars = Array.from(text).filter((char) => /[a-zA-ZáéíóúüÁÉÍÓÚÜñÑ0-9\s.,;:¿?¡!()\-"']/u.test(char)).length;
  score += (readableChars / length) * 10;

  // Análisis de frecuencia: compara la distribución de letras con una distribución aproximada del español.
  // Se aplica principalmente en textos medianos o largos para evitar conclusiones exageradas en frases mínimas.
  if (letters.length >= 20) {
    const counts = {};
    for (const letter of letters) counts[letter] = (counts[letter] || 0) + 1;

    let chiSquare = 0;
    for (const [letter, expectedPercentage] of Object.entries(EXPECTED_SPANISH_FREQUENCY)) {
      const observed = counts[letter] || 0;
      const expected = (expectedPercentage / 100) * letters.length;
      if (expected > 0) {
        chiSquare += Math.pow(observed - expected, 2) / expected;
      }
    }

    // Menor chi-cuadrada significa distribución más parecida al español.
    score += Math.max(0, 45 - chiSquare / 2);
  }

  // Penaliza palabras extremadamente largas sin vocales, patrón típico de texto mal descifrado.
  const suspiciousBlocks = normalized.split(" ").filter((word) => word.length >= 7 && !/[aeiou]/.test(word));
  score -= suspiciousBlocks.length * 7;

  return score;
}

/**
 * Convierte la diferencia entre el mejor y el segundo mejor candidato en una etiqueta comprensible.
 * En mensajes cortos la confianza se reduce porque hay poca evidencia lingüística.
 *
 * @param {number} bestScore - Puntuación del mejor candidato.
 * @param {number} secondScore - Puntuación del segundo candidato.
 * @param {number} inputLength - Longitud del texto cifrado.
 * @returns {{label: string, explanation: string}}
 */
function estimateConfidence(bestScore, secondScore, inputLength) {
  const gap = bestScore - secondScore;

  if (inputLength < 8) {
    return {
      label: "baja",
      explanation: "El texto es muy corto; el sistema entrega una detección automática, pero hay poca evidencia estadística."
    };
  }

  if (gap >= 30 && bestScore >= 35) {
    return {
      label: "alta",
      explanation: "El mejor candidato supera claramente a las alternativas y contiene patrones fuertes de español."
    };
  }

  if (gap >= 12 && bestScore >= 22) {
    return {
      label: "media",
      explanation: "El mejor candidato es razonable, aunque existen alternativas con puntuaciones cercanas."
    };
  }

  return {
    label: "baja",
    explanation: "La diferencia entre candidatos es pequeña o el texto no tiene suficientes patrones lingüísticos claros."
  };
}

/**
 * Genera todos los candidatos de descifrado César y el candidato Atbash, los puntúa y devuelve
 * la opción más probable. En César, el módulo reportado corresponde al desplazamiento usado
 * originalmente para cifrar; para probarlo, se descifra aplicando el negativo de ese módulo.
 *
 * @param {string} cipherText - Texto cifrado ingresado por el usuario.
 * @param {string[]} chars - Conjunto base validado.
 * @returns {{best: object, candidates: object[], confidence: object}}
 */
function autoDecrypt(cipherText, chars) {
  const candidates = [];

  for (let shift = 0; shift < chars.length; shift += 1) {
    const plaintext = transformCaesar(cipherText, chars, -shift);
    candidates.push({
      method: "César",
      shift,
      plaintext,
      score: scoreSpanishPlaintext(plaintext)
    });
  }

  const atbashText = transformAtbash(cipherText, chars);
  candidates.push({
    method: "Atbash",
    shift: null,
    plaintext: atbashText,
    score: scoreSpanishPlaintext(atbashText)
  });

  candidates.sort((a, b) => b.score - a.score);

  const best = candidates[0];
  const second = candidates[1] || { score: 0 };
  const confidence = estimateConfidence(best.score, second.score, Array.from(cipherText).length);

  return { best, candidates, confidence };
}

/**
 * Actualiza el indicador visual de validez del conjunto base.
 */
function updateCharsetStatus() {
  const validation = validateCharset(dom.charsetInput.value);
  dom.charsetStatus.textContent = validation.message;
  dom.charsetStatus.className = `status ${validation.ok ? "ok" : "error"}`;
  return validation;
}

/**
 * Obtiene el modo seleccionado en un grupo de radio buttons.
 *
 * @param {string} name - Nombre del grupo.
 * @returns {string}
 */
function getSelectedRadioValue(name) {
  return document.querySelector(`input[name="${name}"]:checked`).value;
}

/**
 * Muestra u oculta opciones según el modo seleccionado.
 */
function updateVisibleOptions() {
  const operation = getSelectedRadioValue("operation");
  const method = getSelectedRadioValue("method");

  dom.encryptOptions.hidden = operation !== "encrypt";
  dom.shiftGroup.hidden = method !== "caesar" || operation !== "encrypt";
}

/**
 * Renderiza datos generales del resultado.
 *
 * @param {Array<{label: string, value: string}>} items - Pares etiqueta/valor.
 */
function renderMeta(items) {
  dom.resultMeta.innerHTML = `
    <div class="meta-card">
      <div class="meta-grid">
        ${items.map((item) => `
          <div class="meta-item">
            <span class="meta-label">${item.label}</span>
            <span class="meta-value">${item.value}</span>
          </div>
        `).join("")}
      </div>
    </div>
  `;
}

/**
 * Procesa el formulario en modo cifrado o descifrado automático.
 *
 * @param {SubmitEvent} event - Evento del formulario.
 */
function handleSubmit(event) {
  event.preventDefault();

  const validation = updateCharsetStatus();
  if (!validation.ok) {
    dom.resultOutput.value = "";
    renderMeta([
      { label: "Estado", value: "Error en la base" },
      { label: "Acción", value: "Corrige los caracteres" }
    ]);
    dom.analysisDetails.textContent = validation.message;
    return;
  }

  const text = dom.messageInput.value;
  if (text.length === 0) {
    renderMeta([
      { label: "Estado", value: "Sin texto" },
      { label: "Acción", value: "Escribe un mensaje" }
    ]);
    dom.analysisDetails.textContent = "El campo de texto está vacío. Ingresa una oración para cifrar o descifrar.";
    return;
  }

  const operation = getSelectedRadioValue("operation");

  if (operation === "encrypt") {
    const method = getSelectedRadioValue("method");

    if (method === "caesar") {
      const rawShift = Number.parseInt(dom.shiftInput.value, 10);
      const shift = Number.isFinite(rawShift) ? rawShift : 0;
      const normalizedShift = mod(shift, validation.chars.length);
      const result = transformCaesar(text, validation.chars, shift);

      dom.resultOutput.value = result;
      renderMeta([
        { label: "Modo", value: "Cifrado" },
        { label: "Método", value: "César" },
        { label: "Módulo ingresado", value: String(shift) },
        { label: "Módulo normalizado", value: String(normalizedShift) }
      ]);
      dom.analysisDetails.textContent = "Cada carácter encontrado en la base fue desplazado modularmente. Los caracteres fuera de la base se conservaron sin cambios.";
      return;
    }

    const result = transformAtbash(text, validation.chars);
    dom.resultOutput.value = result;
    renderMeta([
      { label: "Modo", value: "Cifrado" },
      { label: "Método", value: "Atbash" },
      { label: "Módulo", value: "No aplica" },
      { label: "Base", value: `${validation.chars.length} caracteres` }
    ]);
    dom.analysisDetails.textContent = "El conjunto base fue invertido: el primer carácter se sustituyó por el último, el segundo por el penúltimo, y así sucesivamente.";
    return;
  }

  const analysis = autoDecrypt(text, validation.chars);
  const { best, candidates, confidence } = analysis;
  const topCandidates = candidates.slice(0, 5);

  dom.resultOutput.value = best.plaintext;
  renderMeta([
    { label: "Modo", value: "Descifrado automático" },
    { label: "Método detectado", value: best.method },
    { label: "Módulo detectado", value: best.shift === null ? "No aplica" : String(best.shift) },
    { label: "Confianza", value: confidence.label }
  ]);

  dom.analysisDetails.innerHTML = `
    <strong>Explicación:</strong> ${confidence.explanation}
    <br />
    El sistema probó todos los desplazamientos César posibles y también Atbash. Después puntuó cada resultado buscando patrones lingüísticos del español.
    <ol>
      ${topCandidates.map((candidate) => `
        <li>
          ${candidate.method}${candidate.shift === null ? "" : `, módulo ${candidate.shift}`}
          — puntuación ${candidate.score.toFixed(2)}
        </li>
      `).join("")}
    </ol>
  `;
}

/**
 * Copia el resultado al portapapeles. Si el navegador no permite la API moderna,
 * selecciona el texto como alternativa manual.
 */
async function copyResultToClipboard() {
  const text = dom.resultOutput.value;
  if (!text) return;

  try {
    await navigator.clipboard.writeText(text);
    dom.analysisDetails.textContent = "Resultado copiado al portapapeles.";
  } catch (error) {
    dom.resultOutput.select();
    dom.analysisDetails.textContent = "No se pudo copiar automáticamente. El resultado quedó seleccionado para que uses Ctrl + C.";
  }
}

/**
 * Restaura los campos iniciales de la aplicación.
 */
function resetApplication() {
  dom.charsetInput.value = SPANISH_CHARSET;
  dom.messageInput.value = "";
  dom.shiftInput.value = "3";
  document.querySelector('input[name="operation"][value="encrypt"]').checked = true;
  document.querySelector('input[name="method"][value="caesar"]').checked = true;
  dom.resultOutput.value = "";
  dom.resultMeta.innerHTML = '<p class="empty-state">Procesa un texto para ver aquí el método, módulo y nivel de confianza.</p>';
  dom.analysisDetails.textContent = "";
  updateVisibleOptions();
  updateCharsetStatus();
}

// Eventos de interfaz.
dom.form.addEventListener("submit", handleSubmit);
dom.charsetInput.addEventListener("input", updateCharsetStatus);
dom.loadSpanishSet.addEventListener("click", () => {
  dom.charsetInput.value = SPANISH_CHARSET;
  updateCharsetStatus();
});
dom.clearCharset.addEventListener("click", () => {
  dom.charsetInput.value = "";
  updateCharsetStatus();
});
dom.copyResult.addEventListener("click", copyResultToClipboard);
dom.resetForm.addEventListener("click", resetApplication);

document.querySelectorAll('input[name="operation"], input[name="method"]').forEach((input) => {
  input.addEventListener("change", updateVisibleOptions);
});

// Estado inicial: se carga una base sugerida para que el usuario pueda probar la herramienta de inmediato.
resetApplication();
