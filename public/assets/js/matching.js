(() => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || '';
  const caseSelect = document.getElementById('matrixCase');
  const runMatrix = document.getElementById('runMatrix');
  const matrixStatus = document.getElementById('matrixStatus');
  const singleStatus = document.getElementById('singleStatus');
  const singleForm = document.getElementById('singleCompareForm');
  const resultsGrid = document.getElementById('resultsGrid');
  const resultsMeta = document.getElementById('resultsMeta');
  const resultObjectUrls = new Set();

  function setStatus(element, message, kind = '') {
    element.textContent = message;
    element.className = `status${kind ? ` ${kind}` : ''}`;
  }

  function tierClass(tier) {
    if (tier === 'REVIEW') return 'review';
    if (tier === 'LOW_SIMILARITY') return 'low';
    return '';
  }

  function clearResultCards() {
    resultObjectUrls.forEach((url) => URL.revokeObjectURL(url));
    resultObjectUrls.clear();
    resultsGrid.replaceChildren();
  }

  function clearResults(message) {
    clearResultCards();
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = message;
    resultsGrid.appendChild(empty);
  }

  function createResultCard(pair) {
    const card = document.createElement('article');
    card.className = 'result-card';

    const images = document.createElement('div');
    images.className = 'result-images';
    for (const photo of [pair.first, pair.second]) {
      const figure = document.createElement('figure');
      figure.className = 'result-image';
      const image = document.createElement('img');
      image.src = photo.url;
      image.alt = photo.alt;
      image.loading = 'lazy';
      const caption = document.createElement('figcaption');
      caption.textContent = photo.label;
      figure.append(image, caption);
      images.appendChild(figure);
    }

    const details = document.createElement('div');
    details.className = 'result-details';
    const score = document.createElement('span');
    score.className = 'score';
    score.textContent = `${Number(pair.similarity).toFixed(2)}%`;
    const tier = document.createElement('span');
    tier.className = `tier ${tierClass(pair.tier)}`;
    tier.textContent = pair.tier.replaceAll('_', ' ');
    details.append(score, tier);
    card.append(images, details);
    return card;
  }

  function renderMatrix(data) {
    clearResultCards();
    resultsMeta.textContent = `${data.caseNo} · ${data.photosCompared} photo(s) · ${data.comparisons.length} pair(s)`;
    if (!data.comparisons.length) {
      clearResults(data.photosCompared < 2
        ? 'At least two valid evidence photos are required to form a comparison pair.'
        : 'No comparison pairs are available for this case.');
      return;
    }

    data.comparisons.forEach((pair) => {
      resultsGrid.appendChild(createResultCard({
        ...pair,
        first: {
          url: pair.first.url,
          label: `Evidence #${pair.first.evidenceId}`,
          alt: `Evidence photo ${pair.first.evidenceId}`
        },
        second: {
          url: pair.second.url,
          label: `Evidence #${pair.second.evidenceId}`,
          alt: `Evidence photo ${pair.second.evidenceId}`
        }
      }));
    });
    document.querySelector('.results-head').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  async function readJsonResponse(response) {
    const payload = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(payload?.error || `Request failed with status ${response.status}.`);
    }
    return payload;
  }

  runMatrix.addEventListener('click', async () => {
    const caseId = caseSelect.value;
    if (!caseId) {
      setStatus(matrixStatus, 'Select a case before running the matrix.', 'error');
      return;
    }
    runMatrix.disabled = true;
    setStatus(matrixStatus, 'Generating missing local embeddings and comparing every photo pair…');
    try {
      const response = await fetch(`/api/cases/${encodeURIComponent(caseId)}/cross-compare`, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken, Accept: 'application/json' }
      });
      const data = await readJsonResponse(response);
      renderMatrix(data);
      setStatus(matrixStatus, 'Case photo matrix completed.', 'success');
    } catch (error) {
      setStatus(matrixStatus, error.message, 'error');
      clearResults('The matrix could not be generated. Resolve the error above and retry.');
      resultsMeta.textContent = 'Comparison failed';
    } finally {
      runMatrix.disabled = false;
    }
  });

  singleForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const reference = document.getElementById('referenceImage').files[0];
    const sample = document.getElementById('sampleImage').files[0];
    if (!reference || !sample) {
      setStatus(singleStatus, 'Choose both images before comparing.', 'error');
      return;
    }

    const submitButton = singleForm.querySelector('button[type="submit"]');
    submitButton.disabled = true;
    setStatus(singleStatus, 'Processing images on the local CLIP-compatible model…');
    try {
      const response = await fetch('/api/matching/compare', {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken, Accept: 'application/json' },
        body: new FormData(singleForm)
      });
      const result = await readJsonResponse(response);
      resultsMeta.textContent = `General visual comparison · ${result.model}`;
      clearResultCards();
      const referenceUrl = URL.createObjectURL(reference);
      const sampleUrl = URL.createObjectURL(sample);
      resultObjectUrls.add(referenceUrl);
      resultObjectUrls.add(sampleUrl);
      resultsGrid.appendChild(createResultCard({
        similarity: result.similarity,
        tier: result.tier,
        first: { url: referenceUrl, label: 'Reference image', alt: 'Uploaded reference image' },
        second: { url: sampleUrl, label: 'Sample image', alt: 'Uploaded sample image' }
      }));
      setStatus(singleStatus, result.disclaimer, 'success');
      document.querySelector('.results-head').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (error) {
      setStatus(singleStatus, error.message, 'error');
    } finally {
      submitButton.disabled = false;
    }
  });

  const selectedCase = document.querySelector('[data-selected-case]')?.dataset.selectedCase;
  if (selectedCase && caseSelect.querySelector(`option[value="${CSS.escape(selectedCase)}"]`)) {
    caseSelect.value = selectedCase;
  }
})();
