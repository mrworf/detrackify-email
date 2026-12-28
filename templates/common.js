/* ==============================================
   DETRACKIFY GUARD - COMMON JAVASCRIPT
   ============================================== */

// Multi-part TLD list for proper domain matching
const MULTI_PART_TLDS = [
  'co.uk', 'com.au', 'gov.uk', 'org.uk', 'net.uk', 'ac.uk', 'edu.au', 
  'gov.au', 'com.br', 'org.br', 'co.in', 'net.in', 'org.in', 'co.za',
  'org.za', 'net.za', 'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp'
];

/* ==============================================
   DOMAIN UTILITY FUNCTIONS
   ============================================== */

// Helper function to extract domain from URL
function extractDomainFromUrl(url) {
  try {
    const parsed = new URL(url);
    return ['http:', 'https:'].includes(parsed.protocol) ? parsed.hostname : null;
  } catch (e) {
    // Ignore errors
  }
  return null;
}

// Extract effective domain for TLD-based matching (last 2+ components)
function extractEffectiveDomain(domain) {
  if (!domain) return null;
  
  const parts = domain.toLowerCase().split('.');
  if (parts.length < 2) return null;
  
  // Check if this domain uses a multi-part TLD
  for (const multiTld of MULTI_PART_TLDS) {
    if (domain.endsWith('.' + multiTld)) {
      // For multi-part TLDs, we need at least 3 components total
      if (parts.length >= 3) {
        return parts.slice(-3).join('.');
      }
      return domain; // If less than 3 parts, use the whole domain
    }
  }
  
  // For regular TLDs, use last 2 components
  return parts.slice(-2).join('.');
}

// Check if two domains match using TLD-based rules
function domainsMatch(domain1, domain2) {
  if (!domain1 || !domain2) return false;
  
  const effective1 = extractEffectiveDomain(domain1);
  const effective2 = extractEffectiveDomain(domain2);
  
  return effective1 === effective2;
}

// Helper function to extract domain from email
function extractDomainFromEmail(email) {
  try {
    if (email && email.includes('@')) {
      return email.split('@')[1].toLowerCase().trim();
    }
  } catch (e) {
    // Ignore errors
  }
  return null;
}

/* ==============================================
   UTILITY FUNCTIONS
   ============================================== */

// Unified function to determine domain highlighting class based on matching rules
function getDomainHighlightClass(targetDomain, senderDomain, originalUrl, resolvedUrl) {
  if (!targetDomain || !senderDomain) {
    return 'domain-highlight-red';
  }
  
  if (resolvedUrl) {
    // Rule 2: If sender and resolve link domains match, highlight green
    const resolvedDomain = extractDomainFromUrl(resolvedUrl);
    if (resolvedDomain && domainsMatch(senderDomain, resolvedDomain)) {
      return 'domain-highlight-green';
    }
  } else {
    // Rule 1: If sender and original link domains match, highlight green
    const originalDomain = extractDomainFromUrl(originalUrl);
    if (originalDomain && domainsMatch(senderDomain, originalDomain)) {
      return 'domain-highlight-green';
    }
  }
  
  return 'domain-highlight-red';
}

// Parse warning type from warning string (format: "type:message")
function parseWarningType(warningString) {
  if (!warningString || !warningString.includes(':')) {
    return 'unexpected_error';
  }
  return warningString.split(':', 2)[0];
}

// Only display locally translated messages, never raw network diagnostics.
function connectionMessage(data, definitions) {
  if (!data || parseWarningType(data.warning) !== 'connection_error') return null;
  const warning = definitions.connection_error;
  if (!warning?.causes) return null;
  const reason = data.connection_reason;
  return Object.hasOwn(warning.causes, reason) ? warning.causes[reason] : warning.causes.unknown;
}

function showConnectionProblem(data, definitions, strings, blocked) {
  const cause = connectionMessage(data, definitions);
  if (!cause) return false;
  const warning = definitions.connection_error;
  const state = document.getElementById('unsafe-state');
  const notice = document.createElement('p');
  notice.setAttribute('role', 'status');
  notice.textContent = cause;
  if (!blocked && !state.classList.contains('hidden')) {
    // The initial URL is known, but its final destination is not.
    state.querySelector('h1').textContent = warning.header;
    state.querySelector('p').hidden = true;
    const summary = document.querySelector('.mobile-summary');
    summary.classList.add('connection-problem');
    summary.querySelector('.unverified').textContent = cause;
    summary.querySelector('.exit-hint').before(notice);
    notice.textContent = warning.actionContent;
    notice.append(document.createElement('br'), strings.continue_original);
  } else {
    // Keep an existing phishing or administrative block prominent.
    document.getElementById('continueForm').before(notice);
  }
  return true;
}

// Helper function to prepare phishing domain data without highlighting
function preparePhishingDomains(senderEmail, senderDisplay, originalUrl, resolvedUrl, senderDomain) {
  const linkUrl = resolvedUrl || originalUrl;
  const linkDomain = extractDomainFromUrl(linkUrl);
  
  return {
    phishingSenderDisplay: senderDisplay || 'Unknown',
    phishingSenderEmail: senderEmail || 'Unknown',
    phishingLinkDomain: linkDomain || 'Unknown'
  };
}





/* ==============================================
   HIGHLIGHTING FUNCTIONS
   ============================================== */

// Only the highlighted span is markup. All mail and remote data stays text.
function highlightPart(text, start, length, className) {
  const fragment = document.createDocumentFragment();
  const span = document.createElement('span');
  span.className = className;
  span.textContent = text.slice(start, start + length);
  fragment.append(text.slice(0, start), span, text.slice(start + length));
  return fragment;
}

function highlightSenderEmail(email, displayName, senderDomain, originalUrl, resolvedUrl) {
  const domain = extractDomainFromEmail(email);
  if (!domain) return email;
  const prefix = displayName ? displayName + ' (' : '';
  const text = prefix + email + (prefix ? ')' : '');
  return highlightPart(text, prefix.length + email.indexOf('@') + 1, domain.length,
    getDomainHighlightClass(domain, senderDomain, originalUrl, resolvedUrl));
}

function highlightUrlDomains(url, senderDomain, resolvedUrl, isOriginalUrl) {
  const domain = extractDomainFromUrl(url);
  if (!domain) return url || '';
  if (resolvedUrl && isOriginalUrl && domainsMatch(senderDomain, extractDomainFromUrl(resolvedUrl))) {
    return url;
  }
  const start = url.indexOf('://') + 3;
  if (url.slice(start, start + domain.length).toLowerCase() !== domain) return url;
  return highlightPart(url, start, domain.length,
    getDomainHighlightClass(domain, senderDomain, url, resolvedUrl));
}

/* ==============================================
   STATE MANAGEMENT FUNCTIONS
   ============================================== */

// Reuse the active warning's text, including its unknown-value fallbacks.
function updateMobileSummary(state, domains) {
  const summary = document.querySelector('.mobile-summary');
  if (!summary) return;
  const phishing = state.id.includes('phishing');
  const unsafe = state.id.includes('unsafe');
  summary.hidden = !(phishing || unsafe);
  if (summary.hidden) return;

  state.classList.add('has-summary');
  summary.querySelector('.phishing').hidden = !phishing;
  summary.querySelector('.identity').hidden = !phishing;
  summary.querySelector('.sender').hidden = phishing;
  summary.querySelector('.mismatch').hidden = phishing || domains.unverified ||
    !domains.senderDomain || domains.senderDomain === 'unknown' || domains.unsafeDomain === 'unknown';
  summary.querySelector('.unverified').hidden = !domains.unverified;
  const destination = summary.querySelector('.destination dd');
  destination.dataset.source = phishing ? 'phishing-link-domain' : 'unsafe-domain';
  const prefix = state.id.startsWith('non-resolve') ? 'non-resolve-' : '';
  for (const field of summary.querySelectorAll('[data-source]')) {
    field.textContent = document.getElementById(prefix + field.dataset.source).textContent;
  }
}


function showBlocked(stateId, reason, strings) {
  showState(stateId);
  if (reason === 'invalid_address') {
    const message = document.querySelector('#' + stateId + ' p');
    if (message) message.textContent = strings.invalid_address || 'This link points to an invalid or non-public address.';
  }
}

function showState(stateId, domains, preserveDetails = false) {
  // Hide all states
  const states = ['checking-state', 'safe-state', 'unsafe-state', 'blocked-state', 'phishing-state',
                  'non-resolve-safe', 'non-resolve-unsafe', 'non-resolve-phishing', 'non-resolve-blocked'];
  states.forEach(id => {
    const el = document.getElementById(id);
    if (el) el.classList.add('hidden');
  });
  
  // Stop progress bar animation when transitioning away from checking state
  // or when showing safe state
  if (stateId === 'safe-state' || stateId === 'non-resolve-safe') {
    const checkingState = document.getElementById('checking-state');
    if (checkingState) {
      const progressBarFill = checkingState.querySelector('.progress-bar-fill');
      if (progressBarFill) {
        // Stop the CSS animation by removing the animation property
        progressBarFill.style.animation = 'none';
      }
    }
  }
  
  // Show the requested state
  const stateEl = document.getElementById(stateId);
  if (stateEl) {
    stateEl.classList.remove('hidden');
    
    // Show/hide technical details based on state
    const techDetailsSection = document.getElementById('technical-details-section');
    const techDetailsContent = document.getElementById('technical-details');
    
    // Handle button and technical details visibility based on state
    const form = document.getElementById('continueForm');
    
    if (stateId === 'checking-state') {
      // Hide form and technical details during checking/resolving
      if (form) form.style.display = 'none';
      if (techDetailsSection) techDetailsSection.style.display = 'none';
      if (techDetailsContent) techDetailsContent.style.display = 'none';
    } else if (stateId === 'blocked-state' || stateId === 'non-resolve-blocked') {
      // Hide form for blocked states, show technical details
      if (form) form.style.display = 'none';
      if (techDetailsSection) techDetailsSection.style.display = '';
    } else {
      // Show form and technical details for all other states (safe, unsafe, phishing)
      if (form) form.style.display = '';
      if (techDetailsSection) techDetailsSection.style.display = '';
    }
    if (stateId !== 'checking-state' && !preserveDetails) {
      if (techDetailsContent) {
        techDetailsContent.style.display = '';
        techDetailsContent.classList.remove('show');
      }
      resetTechnicalDetailsToggle();
    }
    
    // Populate domain information if provided
    if (domains) {
      if (domains.safeDomain) {
        const safeDomainEl = document.getElementById('safe-domain') || document.getElementById('non-resolve-safe-domain');
        if (safeDomainEl) safeDomainEl.textContent = domains.safeDomain;
      }
      if (domains.senderDomain) {
        const senderDomainEl = document.getElementById('sender-domain') || document.getElementById('non-resolve-sender-domain');
        if (senderDomainEl) senderDomainEl.textContent = domains.senderDomain;
      }
      if (domains.unsafeDomain) {
        const unsafeDomainEl = document.getElementById('unsafe-domain') || document.getElementById('non-resolve-unsafe-domain');
        if (unsafeDomainEl) unsafeDomainEl.textContent = domains.unsafeDomain;
      }
      
      // Handle phishing state domain population
      if (domains.phishingSenderDisplay) {
        const phishingSenderDisplayEl = document.getElementById('phishing-sender-display') || document.getElementById('non-resolve-phishing-sender-display');
        if (phishingSenderDisplayEl) phishingSenderDisplayEl.textContent = domains.phishingSenderDisplay;
      }
      if (domains.phishingSenderEmail) {
        const phishingSenderEmailEl = document.getElementById('phishing-sender-email') || document.getElementById('non-resolve-phishing-sender-email');
        if (phishingSenderEmailEl) phishingSenderEmailEl.textContent = domains.phishingSenderEmail;
      }
      if (domains.phishingLinkDomain) {
        const phishingLinkDomainEl = document.getElementById('phishing-link-domain') || document.getElementById('non-resolve-phishing-link-domain');
        if (phishingLinkDomainEl) phishingLinkDomainEl.textContent = domains.phishingLinkDomain;
      }
    }
    updateMobileSummary(stateEl, domains);
  }
}

/* ==============================================
   TECHNICAL DETAILS FUNCTIONS
   ============================================== */

function setTechnicalDetailsToggleState(isOpen) {
  const arrow = document.getElementById('tech-details-arrow');
  const textEl = document.getElementById('tech-details-toggle-text');
  const s = (window.guardOpts && window.guardOpts.jsStrings) || {};
  document.getElementById('technical-details-section').setAttribute('aria-expanded', String(isOpen));
  const hideStr = s.tech_details_hide || 'Hide Details';
  const showStr = s.tech_details_show || 'Show Details';
  if (arrow) arrow.textContent = isOpen ? '▼' : '▶';
  if (textEl) textEl.textContent = isOpen ? hideStr : showStr;
}

function toggleTechnicalDetails() {
  const content = document.getElementById('technical-details');
  const arrow = document.getElementById('tech-details-arrow');
  const textEl = document.getElementById('tech-details-toggle-text');
  
  if (content && arrow && textEl) {
    if (content.classList.contains('show')) {
      content.classList.remove('show');
      setTechnicalDetailsToggleState(false);
    } else {
      content.classList.add('show');
      setTechnicalDetailsToggleState(true);
    }
  }
}

function resetTechnicalDetailsToggle() {
  setTechnicalDetailsToggleState(false);
}

// Generic populate technical details function
function populateTechnicalDetails(data, opts, templateData, warningDefinitions) {
  opts = opts || {};
  templateData = templateData || {};
  warningDefinitions = warningDefinitions || {};
  
  // Get URLs for highlighting logic
  const originalUrl = templateData.url || opts.url || '';
  const unresolved = data && ['ssl_certificate', 'connection_error'].includes(parseWarningType(data.warning));
  const resolvedUrl = data && !unresolved ? data.url : null;
  if (data && data.unverified_url) {
    const label = document.querySelector('#tech-resolved-row .tech-detail-label');
    if (label) label.textContent = opts.jsStrings.unverified_destination;
  }
  
  // Prepare data for technical details mapping
  const senderEmail = templateData.sender_email || opts.sender_email;
  const senderDisplay = templateData.sender_display || opts.sender_display;
  const displayText = templateData.display || opts.display;
  
  // Create mapping object for technical details
  const reason = (data && data.block) || templateData.block_reason || opts.block_reason || '';
  const techDetailsMap = {
    'tech-sender': senderEmail ? highlightSenderEmail(senderEmail, senderDisplay, opts.sender_domain, originalUrl, resolvedUrl) : 'Unknown',
    'tech-link-name': displayText || 'Unknown',
    'tech-original-url': highlightUrlDomains(originalUrl, opts.sender_domain, resolvedUrl, true),
    'tech-resolved-url': (data && data.unverified_url) ||
      (resolvedUrl ? highlightUrlDomains(resolvedUrl, opts.sender_domain, resolvedUrl, false) : ''),
    'tech-title': (opts.resolve && data && data.title) ? (() => {
      let displayTitle = data.title.trim();
      if (displayTitle.length > 100) {
        displayTitle = displayTitle.substring(0, 97) + '...';
      }
      return displayTitle;
    })() : '',
    'tech-warning': (data && data.warning) ? (() => {
      const cause = connectionMessage(data, warningDefinitions);
      if (cause) return cause;
      const warningType = parseWarningType(data.warning);
      const warningDef = warningDefinitions[warningType];
      if (warningDef) {
        return warningDef.header || warningType;
      }
      return warningType;
    })() : '',
    'tech-block-reason': reason === 'invalid_address' ? opts.jsStrings.invalid_address : reason
  };
  
  // Update all technical details elements
  updateTechnicalDetails(techDetailsMap);
  
  // Handle visibility and special cases
  handleTechnicalDetailsVisibility(opts, data, reason);

  // Link-choice row: set checkbox label and ensure unchecked when original differs from resolved
  if (opts.resolve && data && data.original_url) {
    const jsStrings = opts.jsStrings || (window.guardOpts && window.guardOpts.jsStrings) || {};
    const labelEl = document.getElementById('use-original-label');
    const cb = document.getElementById('use-original-checkbox');
    if (labelEl) labelEl.textContent = jsStrings.use_original_label || 'Use the original link from the email.';
    if (cb) cb.checked = false;
  }
}

// Update technical details using mapping object
function updateTechnicalDetails(techDetailsMap) {
  for (const [elementId, value] of Object.entries(techDetailsMap)) {
    const element = document.getElementById(elementId);
    if (element) {
      element.replaceChildren(value);
    } else {
      // Element not found - blank it out in case HTML had temp value
      console.warn(`Technical details element not found: ${elementId}`);
    }
  }
}

// Handle visibility of technical detail rows
function handleTechnicalDetailsVisibility(opts, data, reason) {
  const ROW_VISIBILITY = [
    ['tech-resolved-row', function() { return opts.resolve && data &&
      (data.unverified_url || (data.url && !['ssl_certificate', 'connection_error'].includes(parseWarningType(data.warning)))); }],
    ['tech-title-row', function() { return opts.resolve && data && data.title; }],
    ['tech-warning-row', function() { return data && data.warning; }],
    ['tech-block-reason-row', function() { return Boolean(reason); }],
    ['tech-link-choice-row', function() { return opts.resolve && data && data.original_url; }]
  ];
  ROW_VISIBILITY.forEach(function(entry) {
    const id = entry[0];
    const cond = entry[1];
    const row = document.getElementById(id);
    if (row) row.style.display = cond() ? '' : 'none';
  });
}



/* ==============================================
   BUTTON & PROGRESS BAR FUNCTIONS
   ============================================== */

function serviceContext(data, reason, original, strings) {
  const service = data.known_service;
  if (!strings || !service || original || data.domains_match !== false || reason ||
      data.block || data.warning || data.unverified_url || !data.hash ||
      !data.url?.startsWith('https://') ||
      extractDomainFromUrl(data.url)?.replace(/\.$/, '') !== service.hostname) return null;
  const copy = strings.categories[service.category];
  if (!copy?.description || !copy.question) return null;
  return {heading: strings.heading, button: strings.button, question: copy.question,
    description: copy.description.replace('{service}', () => '\u2068' + service.name + '\u2069'),
    caution: copy.caution || ''};
}

function renderService(context) {
  const panel = document.getElementById('service-context');
  if (!panel) return;
  const title = document.querySelector('#unsafe-state h1');
  if (!title) return;
  if (!title.dataset.initial) title.dataset.initial = title.textContent;
  title.textContent = context ? context.heading : title.dataset.initial;
  panel.hidden = !context;
  document.querySelector('.mobile-summary .exit-hint').hidden = Boolean(context);
  for (const field of ['description', 'question', 'caution']) {
    const el = panel.querySelector('.service-' + field);
    el.textContent = context ? context[field] : '';
    el.hidden = !el.textContent;
  }
}

function setupButtonCore(isSafe, jsStrings, immediate, context = null) {
  const color = context ? 'cont-service' : (isSafe ? 'cont-safe' : 'cont-unsafe');
  jsStrings = jsStrings || {};
  const button = document.getElementById('cont');
  const buttonText = document.getElementById('button-text');
  const redirectingText = document.getElementById('redirecting-text');
  
  if (buttonText) {
    buttonText.textContent = context ? context.button : isSafe ?
      (jsStrings.button_continue_safe || 'Go to website') :
      (jsStrings.button_continue || 'Continue anyway (not recommended)');
  }
  if (redirectingText) {
    redirectingText.textContent = isSafe ?
      (jsStrings.redirecting_final || 'Redirecting to final destination...') :
      (jsStrings.redirecting_generic || 'Redirecting...');
  }
  
  if (button) {
    cancelAnimationFrame(button.progressFrame);
    button.classList.remove('cont-safe', 'cont-unsafe', 'cont-service');
    button.style.display = '';
    button.disabled = !immediate;
    if (immediate) {
      const progressBar = document.getElementById('button-progress');
      if (progressBar) {
        progressBar.style.display = 'none';
        progressBar.style.width = '0%';
      }
      button.classList.add(color);
    } else {
      startProgressBar((window.guardOpts && window.guardOpts.timeout_ms) || 2000, color);
    }
    button.onclick = function() {
      button.style.display = 'none';
      const redirectingState = document.getElementById('redirecting-state');
      if (redirectingState) redirectingState.classList.remove('hidden');
    };
  }
}

function setupButton(isSafe, jsStrings) {
  setupButtonCore(isSafe, jsStrings, false);
}

function setupButtonImmediate(isSafe, jsStrings) {
  setupButtonCore(isSafe, jsStrings, true);
}

// Progress bar function
function startProgressBar(duration, color) {
  var button = document.getElementById('cont');
  var progressBar = document.getElementById('button-progress');

  if (button && progressBar) {
    progressBar.style.display = '';
    var startTime = Date.now();

    var updateProgress = function() {
      var elapsed = Date.now() - startTime;
      var progress = Math.min(elapsed / duration, 1);
      var remainingWidth = (1 - progress) * 100;

      progressBar.style.width = remainingWidth + '%';

      if (progress < 1) {
        button.progressFrame = requestAnimationFrame(updateProgress);
      } else {
        button.disabled = false;
        progressBar.style.display = 'none';
        if (color && button) {
          button.classList.add(color);
        }
      }
    };

    button.progressFrame = requestAnimationFrame(updateProgress);
  }
}

/* ==============================================
   RESOLVE MODE FUNCTIONS
   ============================================== */

function handleNonResolveMode(opts, warningDefinitions) {
  // Extract domains for comparison
  var urlDomain = extractDomainFromUrl(opts.url || window.location.search);
  var senderDomain = opts.sender_domain;
  var s = opts.jsStrings || {};
  
  if (urlDomain && senderDomain) {
    // Simple domain comparison using the new domain matching logic
    var domainsMatchResult = domainsMatch(urlDomain, senderDomain);
    
    if (domainsMatchResult) {
      showState('non-resolve-safe', { safeDomain: urlDomain });
      setupButtonImmediate(true, s);
    } else {
      showState('non-resolve-unsafe', { 
        senderDomain: senderDomain, 
        unsafeDomain: urlDomain 
      });
      setupButton(false, s);
    }
  } else {
    // If we can't determine domains, show unsafe
    showState('non-resolve-unsafe', { 
      senderDomain: senderDomain || 'unknown', 
      unsafeDomain: urlDomain || 'unknown' 
    });
    setupButton(false, s);
  }
  
  // Populate technical details for non-resolve mode
  populateTechnicalDetails(null, opts, window.templateData || {});
}

// Only the resolved destination has a verified verdict. An override requires confirmation.
function selectedTarget(data, blockReason, original) {
  if (original) return { url: data.original_url, hash: data.original_hash, safe: false };
  return { url: data.url, hash: data.hash, safe: safeToContinue(data, blockReason) };
}

function safeToContinue(data, blockReason) {
  return Boolean(data.domains_match && !blockReason && !data.block && !data.warning);
}

function handleResolveMode(opts, warningDefinitions) {
  // Get template data and block reason early
  const templateData = window.templateData || {};
  var blockReason = templateData.block_reason || opts.block_reason || '';
  var s = opts.jsStrings || {};
  
  var controller = new AbortController();
  var timer = setTimeout(function () { controller.abort(); }, (opts.timeout_ms || 0) + 10000);
  
  // Minimum display time for checking state
  var minDisplayTime = 1000;
  var resolveStartTime = Date.now();
  
  fetch('/guard/resolve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sha: opts.sha, data: opts.data }),
    signal: controller.signal
  })
  .then(function (r) {
    if (!r.ok) {
      var ct = r.headers.get('content-type') || '';
      if (ct.indexOf('application/json') === 0) {
        return r.json().then(function (j) {
          throw { status: r.status, message: j.error || '' };
        });
      }
      throw { status: r.status };
    }
    return r.json();
  })
  .then(function (data) {
    // Store resolved URL data
    if (data.url && data.hash) {
      var u = document.getElementById('final');
      var h = document.getElementById('hash');
      if (u) u.value = data.url;
      if (h) h.value = data.hash;
    }
    // Check for auto redirect before minimum display time
    const isSafeLink = safeToContinue(data, blockReason);
    if (opts.auto_redirect && isSafeLink) {
      var startField = document.querySelector('input[name="ts"]');
      if (startField && opts.timeout_ms) {
        var startVal = parseFloat(startField.value) || Date.now() / 1000;
        startField.value = (startVal - (opts.timeout_ms / 1000)).toString();
      }
      var form = document.getElementById('continueForm');
      if (form) form.submit();
      return;
    }
    
    const hasBlockingWarning = data.warning && opts.deny_on_warnings &&
      opts.deny_on_warnings.includes(parseWarningType(data.warning));

    // Calculate remaining time to meet minimum display requirement (only for non-safe links)
    var elapsed = Date.now() - resolveStartTime;
    var remainingTime = isSafeLink ? 0 : Math.max(0, minDisplayTime - elapsed);
    
    setTimeout(function() {
      if (data.block || hasBlockingWarning) {
        showBlocked('blocked-state', data.block, s);
        showConnectionProblem(data, warningDefinitions, s, true);
        populateTechnicalDetails(data, opts, templateData, warningDefinitions);
        return;
      }

      populateTechnicalDetails(data, opts, templateData, warningDefinitions);
      const choice = document.getElementById('use-original-checkbox');
      function renderChoice(original, preserveDetails) {
        const target = selectedTarget(data, blockReason, original);
        document.getElementById('final').value = target.url;
        document.getElementById('hash').value = target.hash;
        const domain = extractDomainFromUrl(target.url);
        const label = document.querySelector('.selected-original');
        if (label) {
          label.hidden = !original;
          label.textContent = original ?
            document.getElementById('tech-original-label').textContent + ' ' + domain : '';
        }
        const unverified = data.warning && ['connection_error', 'connection_timeout',
          'too_many_redirects', 'request_error', 'unexpected_error'].includes(parseWarningType(data.warning));
        if (blockReason === 'phishy') {
          const domains = preparePhishingDomains(templateData.sender_email || opts.sender_email,
            templateData.sender_display || opts.sender_display, target.url);
          showState('phishing-state', { ...domains, unverified }, preserveDetails);
        } else if (target.safe) {
          showState('safe-state', { safeDomain: domain }, preserveDetails);
        } else {
          showState('unsafe-state', { senderDomain: opts.sender_domain,
            unsafeDomain: domain, unverified }, preserveDetails);
          if (domainsMatch(domain, opts.sender_domain)) {
            const mismatch = document.querySelector('.mobile-summary .mismatch');
            if (mismatch) mismatch.hidden = true;
          }
        }
        const context = serviceContext(data, blockReason, original, templateData.services);
        renderService(context);
        setupButtonCore(target.safe, s, target.safe, context);
      }
      renderChoice(false, false);
      if (choice && data.original_url && data.original_hash) {
        choice.onchange = () => renderChoice(choice.checked, true);
      }

      // A matching hostname alone does not clear a certificate or other warning.
      if (data.warning && !showConnectionProblem(data, warningDefinitions, s, false)) {
        const warning = warningDefinitions[parseWarningType(data.warning)];
        const summary = document.querySelector('.mobile-summary');
        if (summary && data.domains_match) summary.querySelector('.mismatch').hidden = true;
        if (warning) {
          const notice = document.createElement('p');
          notice.setAttribute('role', 'status');
          notice.textContent = warning.header;
          if (parseWarningType(data.warning) === 'ssl_certificate') {
            if (data.unverified_url) {
              const preview = document.createElement('bdi');
              preview.dir = 'ltr';
              preview.textContent = extractDomainFromUrl(data.unverified_url);
              notice.append(document.createElement('br'), s.unverified_destination + ': ', preview);
            }
            notice.append(document.createElement('br'), s.continue_original);
          }
          document.getElementById('continueForm').before(notice);
        }
      }

    }, remainingTime);
  })
  .catch(function (err) {
    // Handle errors by showing unsafe state
    var elapsed = Date.now() - resolveStartTime;
    var remainingTime = Math.max(0, minDisplayTime - elapsed);

    setTimeout(function() {
      var senderDomain = opts.sender_domain;
      var urlDomain = extractDomainFromUrl(opts.url);
      
      if (opts.resolution_required || (opts.deny_on_warnings && opts.deny_on_warnings.length)) {
        showState('blocked-state');
        populateTechnicalDetails(null, opts, templateData, warningDefinitions);
        return;
      }
      // The original signed guard route accepts POST without a resolution hash.
      document.getElementById('continueForm').removeAttribute('action');
      if (blockReason === 'phishy') {
        const domains = preparePhishingDomains(templateData.sender_email, templateData.sender_display, opts.url);
        showState('phishing-state', { ...domains, unverified: true });
      } else {
        showState('unsafe-state', {
          unverified: true,
          senderDomain: senderDomain,
          unsafeDomain: urlDomain || 'unknown'
        });
      }
      setupButton(false, s);
      
      // Populate technical details for error case
      populateTechnicalDetails(null, opts, window.templateData || {}, warningDefinitions);
    }, remainingTime);
  })
  .finally(function () {
    clearTimeout(timer);
  });
}

/* ==============================================
   INITIALIZATION
   ============================================== */

// Main initialization function that can be called by templates
function initializeGuard(opts, jsStrings, warningDefinitions, templateData) {
  opts = opts || window.guardOpts || {};
  jsStrings = jsStrings || {};
  warningDefinitions = warningDefinitions || {};
  templateData = templateData || {};
  const toggle = document.getElementById('technical-details-section');
  if (toggle && !toggle.onclick) toggle.onclick = toggleTechnicalDetails;
  opts.jsStrings = jsStrings;
  opts.url = templateData.url || opts.url;

  // Check for blocking reason from server-side or template data
  var blockReason = templateData.block_reason || opts.block_reason || '';
  
  // Check if this is a phishing case
  if (blockReason === 'phishy') {
    if (opts.resolve) {
      // For resolve mode, still resolve the link but show phishing warning
      showState('checking-state');
      handleResolveMode(opts, warningDefinitions);
      return;
    } else {
      // For non-resolve mode, show phishing warning immediately
      const phishingDomains = preparePhishingDomains(
        templateData.sender_email || opts.sender_email, 
        templateData.sender_display || opts.sender_display, 
        templateData.url || opts.url, 
        null, 
        opts.sender_domain
      );
      showState('non-resolve-phishing', phishingDomains);
      setupButton(false, opts.jsStrings);
      populateTechnicalDetails(null, opts, templateData, warningDefinitions);
      return;
    }
  }
  
  // Check if there's an initial block - if so, never resolve and show blocked state immediately
  if (blockReason && typeof blockReason === 'string' && blockReason.trim().length > 0) {
    showBlocked(opts.resolve ? 'blocked-state' : 'non-resolve-blocked', blockReason, opts.jsStrings);
    // Populate technical details even for blocked links (but no resolve data)
    populateTechnicalDetails(null, opts, templateData, warningDefinitions);
    return;
  }
  
  if (opts.resolve) {
    // Always show checking state initially
    showState('checking-state');

    handleResolveMode(opts, warningDefinitions);
  } else {
    // Non-resolve mode - compare domains immediately
    handleNonResolveMode(opts, warningDefinitions);
  }

  // Initialize URL highlighting for existing elements
  var urlEl = document.getElementById('url');
  if (urlEl) {
    urlEl.replaceChildren(highlightUrlDomains(urlEl.textContent, opts.sender_domain, null, false));
  }
}