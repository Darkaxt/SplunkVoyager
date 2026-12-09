(() => {
const {apiRequest, showError, showSuccess, escapeHTML, formatDate, formatJSON, copyToClipboard, vConfirm} = window.Voyager;
const SERVER_PAGE = 1000;   // rows per server page (the API's largest page)

// execution_detail.js

// Get global config and results data
const config = window.Voyager.executionDetailConfig || {};
// the results come with the configuration (config.results), from the template

document.addEventListener('DOMContentLoaded', function() {
    // Format dates (Assume formatDate is global)
    document.querySelectorAll('.date-format').forEach(element => {
        const dateString = element.textContent.trim();
        if (dateString && dateString !== '-') {
            try { element.textContent = formatDate(dateString); }
            catch(e) { console.error("Error formatting date:", dateString, e); }
        }
    });

    // Re-run query button
    const rerunButton = document.getElementById('rerun-query-btn');
    if (rerunButton) {
        rerunButton.addEventListener('click', async (event) => {
            event.preventDefault();

            // Get needed data from button attributes or config
            const definitionId = rerunButton.getAttribute('data-definition-id') || config.definitionId;
            const domain = rerunButton.getAttribute('data-domain') || config.domain;

            if (!definitionId || !domain) {
                showError('Missing data required to re-run query (Definition ID or Domain). Check button attributes.');
                return;
            }

            if (!await vConfirm({title: 'Re-run this query?', label: 'Re-run', lines: ['A new search runs on Splunk and its results replace the cached ones.']})) {
                return;
            }

            rerunButton.disabled = true;
            rerunButton.textContent = 'Refreshing...';
            const originalText = 'Re-run Query';

            try {
                const response = await apiRequest(`/api/query/definition/${definitionId}/rerun`, {
                    method: 'POST',
                    body: JSON.stringify({ domain: domain })
                });

                if (response.status === 'success') {
                    showSuccess(`Query Definition ${definitionId} refresh initiated. Results updated.`);
                    setTimeout(() => window.location.reload(), 1500);
                } else if (response.status === 'pending') {
                    showError(response.message || `Query Definition ${definitionId} refresh is already in progress.`);
                } else {
                    showError(response.message || `Failed to re-run query definition ${definitionId}.`);
                }
            } catch (error) {
                showError(error.message || `Error occurred while trying to re-run query definition ${definitionId}.`);
            } finally {
                rerunButton.disabled = false;
                rerunButton.textContent = originalText;
            }
        });
    }

    // Delete execution button
    const deleteButton = document.getElementById('delete-execution-btn');
    if (deleteButton) {
        deleteButton.addEventListener('click', async () => {
            const executionId = deleteButton.getAttribute('data-execution-id') || config.executionId;
            if (!await vConfirm({title: 'Delete this query execution record?', label: 'Delete record', lines: ['Its stored results are removed.', "If it is the query's last execution, the saved query is removed too.", 'This cannot be undone.']})) {
                return;
            }
            if (!executionId) {
                showError('Execution ID not found.');
                return;
            }
            try {
                deleteButton.disabled = true;
                const response = await apiRequest(`/api/query/execution/${executionId}/delete`, { method: 'POST' });
                if (response.status === 'success') {
                    showSuccess('Query execution deleted successfully');
                    // Redirect to the session detail page
                    window.location.href = config.sessionDetailUrl;
                } else {
                    showError(response.message || 'Failed to delete execution');
                    deleteButton.disabled = false;
                }
            } catch (error) {
                showError(error.message || 'Failed to delete execution');
                deleteButton.disabled = false;
            }
        });
    }

    // Display query results
    const resultsContainer = document.getElementById('results-data');
    const loadingSpinner = document.getElementById('results-loading');
    const exportButtonsContainer = document.getElementById('export-options-container');

    if (resultsContainer && loadingSpinner) {
        loadingSpinner.style.display = 'block';
        setTimeout(() => {
            try {
                const results = config.results;
                resultsContainer.innerHTML = '';

                if (results === null || results === undefined) {
                    resultsContainer.innerHTML = '<p>No results data available for this execution.</p>';
                    if (exportButtonsContainer) exportButtonsContainer.style.display = 'none';
                } else {
                    if (results && results.fields && Array.isArray(results.fields) && results.rows && Array.isArray(results.rows)) {
                        if (results.rows.length > 0) {
                            showServerPage(resultsContainer, results, 0, results.rows);
                        } else {
                            resultsContainer.innerHTML = '<p>Query completed successfully, but returned 0 rows.</p>';
                        }
                    } else if (results && typeof results === 'object') {
                        resultsContainer.innerHTML = formatJSON(results);
                    } else {
                        resultsContainer.innerHTML = `<pre>${escapeHTML(String(results))}</pre>`;
                    }
                    if (exportButtonsContainer) exportButtonsContainer.style.display = 'flex';
                    setupExportButtons(results);
                }
            } catch (e) {
                console.error('Error displaying results:', e);
                resultsContainer.innerHTML = `<div class="error-message">Error displaying results: ${escapeHTML(e.message)}</div>`;
                if (exportButtonsContainer) exportButtonsContainer.style.display = 'none';
                setupExportButtons(null);
            }
        }, 10);
    } else {
        if (exportButtonsContainer) exportButtonsContainer.style.display = 'none';
    }
});

// --- Helper Functions ---

// The table of one server page (rows offset .. offset + rows.length of results.row_count). A result larger than a
// page gets "Rows a-b of N" with Previous/Next, which read the other rows from the server; a Release 4 result
// (rows kept inline) gets a Convert button that moves its rows to the rows table.
function showServerPage(container, results, offset, rows) {
    const total = results.row_count != null ? results.row_count : rows.length;
    container.replaceChildren();
    const partialNote = partialResultsNotice(results);
    if (partialNote) container.appendChild(partialNote);
    const bar = document.createElement('div');
    bar.className = 'server-pager';
    bar.style.cssText = 'display:flex;gap:0.5rem;align-items:center;margin:0 0 0.5rem;flex-wrap:wrap;';
    if (total > rows.length) {
        const info = document.createElement('strong');
        info.textContent = `Rows ${(offset + 1).toLocaleString()}-${(offset + rows.length).toLocaleString()} of ${total.toLocaleString()}`;
        const go = (label, off, ok) => {
            const b = document.createElement('button');
            b.className = 'btn-sm';
            b.textContent = label;
            b.disabled = !ok;
            b.addEventListener('click', async () => {
                b.disabled = true;
                try {
                    const page = await apiRequest(`/api/query/definition/${encodeURIComponent(config.definitionId)}/rows?offset=${off}&limit=${SERVER_PAGE}`);
                    showServerPage(container, {...results, row_count: page.total}, page.offset, page.rows);
                } catch (e) { showError(e.message || 'Could not read the rows'); b.disabled = false; }
            });
            return b;
        };
        const note = document.createElement('span');
        note.className = 'muted';
        note.textContent = 'The table below shows, pages and counts the rows of this page.';
        bar.append(info, go('Previous', Math.max(0, offset - SERVER_PAGE), offset > 0),
                   go('Next', offset + SERVER_PAGE, offset + rows.length < total), note);
    }
    if (results.rows_table === false && config.definitionId) {
        const cv = document.createElement('button');
        cv.className = 'btn-sm';
        cv.textContent = 'Convert results';
        cv.title = 'Store these results as rows (the current layout), so they are read page by page instead of whole.';
        cv.addEventListener('click', async () => {
            cv.disabled = true;
            try {
                await apiRequest(`/api/query/definition/${encodeURIComponent(config.definitionId)}/convert`, {method: 'POST', body: '{}'});
                showSuccess('Results converted');
                window.location.reload();
            } catch (e) { showError(e.message || 'Could not convert the results'); cv.disabled = false; }
        });
        bar.appendChild(cv);
    }
    if (bar.childNodes.length) container.appendChild(bar);
    container.appendChild(createEnhancedResultsTable(results.fields, rows, total > rows.length ? offset : null, total));
}

/**
 * Create an enhanced table with pagination, scrolling, controlled wrapping,
 * and double-click column resizing.
 * @param {Array<string|{name: string}>} fields - Array of field names or objects with a 'name' property.
 * @param {Array<Array<any>>} rows - Array of arrays representing the data rows.
 * @returns {HTMLElement} - The container element holding the table and controls.
 */
function createEnhancedResultsTable(fields, rows, serverOffset = null, total = rows.length) {
    // serverOffset: the first row's index when rows is one server page of a larger result (null: all rows)
    const rowBase = serverOffset || 0, ofPage = serverOffset !== null ? ' on this page' : '';
    // --- Configuration ---
    const rowsPerPageOptions = [25, 50, 100, 250, 500, 1000];
    const initialRowsPerPage = 100;
    const minLineLengthForManualBreak = 100; // Min characters before inserting <br>

    // --- State Variables ---
    let rowsPerPage = initialRowsPerPage;
    let totalPages = Math.ceil(rows.length / rowsPerPage);
    if (totalPages === 0) totalPages = 1;
    let currentPage = 1;

    // --- Create Main Container Elements ---
    const container = document.createElement('div');
    container.className = 'enhanced-results-container';

    const tableContainerWrapper = document.createElement('div');
    tableContainerWrapper.className = 'table-container-wrapper';

    const topScrollContainer = document.createElement('div');
    topScrollContainer.className = 'horizontal-scroll-container';
    const topScrollContent = document.createElement('div');
    topScrollContent.className = 'horizontal-scroll-content';
    topScrollContainer.appendChild(topScrollContent);

    const tableWrapper = document.createElement('div');
    tableWrapper.className = 'table-wrapper';

    const table = document.createElement('table');
    table.className = 'results-table';

    // --- Create Table Header (thead) ---
    const thead = document.createElement('thead');
    const headerRow = document.createElement('tr');
    const rowNumHeader = document.createElement('th');
    rowNumHeader.textContent = '#';
    rowNumHeader.className = 'row-number-cell';
    headerRow.appendChild(rowNumHeader);

    fields.forEach((field, index) => {
        const th = document.createElement('th');
        const fieldName = (typeof field === 'object' && field !== null && field.name) ? field.name : String(field);
        th.textContent = fieldName;
        // Apply styles based on column index if needed (e.g., for MDR_UUID min-width)
        // Example: If using nth-child CSS for min-width, no JS needed here.
        // If using classes:
        // if (index + 1 === 1) { th.classList.add('header-mdr-uuid'); }
        headerRow.appendChild(th);
    });
    thead.appendChild(headerRow);
    table.appendChild(thead);

    // --- Render Table Page Function ---
    function renderTablePage(page) {
        // Clear existing tbody
        const existingTbody = table.querySelector('tbody');
        if (existingTbody) table.removeChild(existingTbody);

        const tbody = document.createElement('tbody');
        const startIndex = (page - 1) * rowsPerPage;
        const endIndex = Math.min(startIndex + rowsPerPage, rows.length);

        for (let i = startIndex; i < endIndex; i++) {
            const rowData = rows[i];
            if (!Array.isArray(rowData)) {
                console.warn(`Row data at index ${i} is not an array, skipping.`);
                continue;
            }

            const tr = document.createElement('tr');

            // Add Row Number Cell
            const rowNumCell = document.createElement('td');
            rowNumCell.textContent = (rowBase + i + 1).toString();
            rowNumCell.className = 'row-number-cell';
            tr.appendChild(rowNumCell);

            // Add Data Cells
            for (let j = 0; j < fields.length; j++) {
                 if (j >= rowData.length) {
                    const emptyTd = document.createElement('td');
                    tr.appendChild(emptyTd);
                    continue;
                 }

                const fieldInfo = fields[j];
                const fieldName = (typeof fieldInfo === 'object' && fieldInfo !== null && fieldInfo.name) ? fieldInfo.name : String(fieldInfo);
                const cellData = rowData[j];
                const td = document.createElement('td');

                let isFormatted = false; // Flag

                // --- Handle specific types FIRST (null, bool, number, JSON/Object) ---
                if (cellData === null || cellData === undefined) {
                    td.innerHTML = '<em>null</em>'; td.className = 'cell-null'; isFormatted = true;
                } else if (typeof cellData === 'boolean') {
                    td.textContent = cellData.toString(); td.className = 'cell-boolean'; isFormatted = true;
                } else if (typeof cellData === 'number') {
                    td.textContent = cellData.toLocaleString(); td.className = 'cell-number'; isFormatted = true;
                } else if (typeof cellData === 'object' || (typeof cellData === 'string' && (cellData.trim().startsWith('{') || cellData.trim().startsWith('[')))) {
                    try {
                        const jsonData = (typeof cellData === 'string') ? JSON.parse(cellData.trim()) : cellData;
                        td.innerHTML = formatJSON(jsonData); // Assumes formatJSON returns <pre>
                        td.className = (Array.isArray(jsonData)) ? 'cell-json' : 'cell-object';
                        isFormatted = true;
                    } catch(e) { console.warn("Failed to parse/format potential JSON cell:", cellData, e); }
                }
                // --- END Specific Type Logic ---


                // --- Handle regular strings AND apply manual line breaking ---
                if (!isFormatted) {
                    const cellText = String(cellData);
                    td.classList.add('cell-string'); // Add generic string class

                    // Add specific class if needed for styling (instead of nth-child)
                    if (j === 0) { td.classList.add('cell-mdr-uuid'); } // Example

                    // Apply manual line breaking
                    if (cellText.length > minLineLengthForManualBreak && cellText.includes(' ')) {
                        let resultHtml = '';
                        let currentIndex = 0;
                        const escapedText = escapeHTML(cellText);

                        while (currentIndex < escapedText.length) {
                            let searchBreakIndex = currentIndex + minLineLengthForManualBreak;
                            if (searchBreakIndex >= escapedText.length) {
                                resultHtml += escapedText.substring(currentIndex); break;
                            }
                            let breakIndex = escapedText.indexOf(' ', searchBreakIndex);
                            if (breakIndex === -1) {
                                resultHtml += escapedText.substring(currentIndex); break;
                            } else {
                                resultHtml += escapedText.substring(currentIndex, breakIndex) + '<br>';
                                currentIndex = breakIndex + 1;
                            }
                        }
                        td.innerHTML = resultHtml;
                    } else {
                        td.textContent = cellText; // Set as text if short or no spaces
                    }
                    isFormatted = true; // Mark as handled
                }
                // --- END String Handling ---

                tr.appendChild(td);
            } // end for loop (j - columns)
            tbody.appendChild(tr);
        } // end for loop (i - rows)

        table.appendChild(tbody);
        updatePaginationUI(page);

        // --- Call Adjustments AFTER tbody is appended ---
        requestAnimationFrame(() => {
            synchronizeScrollbars();
        });
    } // --- End renderTablePage ---


    // --- Pagination UI Elements and Logic ---
    // (Pagination elements: paginationContainer, paginationInfo, buttons, input, select etc.)
    // (Code is identical to previous correct version - omitted here for brevity)
    const paginationContainer = document.createElement('div');
    paginationContainer.className = 'pagination-controls';
    const paginationInfo = document.createElement('div');
    paginationInfo.className = 'pagination-info';
    paginationContainer.appendChild(paginationInfo);
    const paginationButtons = document.createElement('div');
    paginationButtons.className = 'pagination-buttons';
    const firstPageBtn = document.createElement('button'); firstPageBtn.innerHTML = '«'; firstPageBtn.className = 'pagination-btn'; firstPageBtn.title = 'First Page';
    firstPageBtn.addEventListener('click', () => { if (currentPage > 1) { currentPage = 1; renderTablePage(currentPage); } }); paginationButtons.appendChild(firstPageBtn);
    const prevPageBtn = document.createElement('button'); prevPageBtn.innerHTML = '‹'; prevPageBtn.className = 'pagination-btn'; prevPageBtn.title = 'Previous Page';
    prevPageBtn.addEventListener('click', () => { if (currentPage > 1) { currentPage--; renderTablePage(currentPage); } }); paginationButtons.appendChild(prevPageBtn);
    const pageNumberContainer = document.createElement('div'); pageNumberContainer.className = 'page-number-container';
    const pageNumberInput = document.createElement('input'); pageNumberInput.type = 'number'; pageNumberInput.min = 1; pageNumberInput.max = totalPages; pageNumberInput.value = currentPage; pageNumberInput.className = 'page-number-input';
    pageNumberInput.addEventListener('change', () => { let newPage = parseInt(pageNumberInput.value, 10); if (isNaN(newPage)) newPage = 1; if (newPage < 1) newPage = 1; if (newPage > totalPages) newPage = totalPages; currentPage = newPage; pageNumberInput.value = currentPage; renderTablePage(currentPage); });
    const pageCount = document.createElement('span'); pageCount.className = 'page-count'; pageCount.textContent = ` / ${totalPages}`;
    pageNumberContainer.appendChild(pageNumberInput); pageNumberContainer.appendChild(pageCount); paginationButtons.appendChild(pageNumberContainer);
    const nextPageBtn = document.createElement('button'); nextPageBtn.innerHTML = '›'; nextPageBtn.className = 'pagination-btn'; nextPageBtn.title = 'Next Page';
    nextPageBtn.addEventListener('click', () => { if (currentPage < totalPages) { currentPage++; renderTablePage(currentPage); } }); paginationButtons.appendChild(nextPageBtn);
    const lastPageBtn = document.createElement('button'); lastPageBtn.innerHTML = '»'; lastPageBtn.className = 'pagination-btn'; lastPageBtn.title = 'Last Page';
    lastPageBtn.addEventListener('click', () => { if (currentPage < totalPages) { currentPage = totalPages; renderTablePage(currentPage); } }); paginationButtons.appendChild(lastPageBtn);
    const rowsPerPageContainer = document.createElement('div'); rowsPerPageContainer.className = 'rows-per-page';
    const rowsPerPageLabel = document.createElement('label'); rowsPerPageLabel.textContent = 'Rows per page: '; const selectId = 'rows-per-page-select-id-' + Math.random().toString(36).substring(2, 9); rowsPerPageLabel.htmlFor = selectId;
    const rowsPerPageSelect = document.createElement('select'); rowsPerPageSelect.className = 'rows-per-page-select'; rowsPerPageSelect.id = selectId;
    rowsPerPageOptions.forEach(value => { const option = document.createElement('option'); option.value = value; option.textContent = value; if (value === rowsPerPage) option.selected = true; rowsPerPageSelect.appendChild(option); });
    rowsPerPageSelect.addEventListener('change', () => {
        const newRowsPerPage = parseInt(rowsPerPageSelect.value, 10);
        const firstRowIndexOfCurrentPage = (currentPage - 1) * rowsPerPage;
        totalPages = Math.ceil(rows.length / newRowsPerPage);
        if (totalPages === 0) totalPages = 1;
        let newCurrentPage = Math.floor(firstRowIndexOfCurrentPage / newRowsPerPage) + 1;
        newCurrentPage = Math.max(1, Math.min(totalPages, newCurrentPage));
        rowsPerPage = newRowsPerPage;
        currentPage = newCurrentPage;
        pageCount.textContent = ` / ${totalPages}`;
        pageNumberInput.max = totalPages;
        renderTablePage(currentPage);
    });
    rowsPerPageContainer.appendChild(rowsPerPageLabel); rowsPerPageContainer.appendChild(rowsPerPageSelect);
    paginationContainer.appendChild(paginationInfo); paginationContainer.appendChild(paginationButtons); paginationContainer.appendChild(rowsPerPageContainer);
    // --- End Pagination ---

    function updatePaginationUI(page) {
        const startRow = rows.length === 0 ? 0 : (page - 1) * rowsPerPage + 1;
        const endRow = Math.min(page * rowsPerPage, rows.length);
        paginationInfo.textContent = `Showing ${startRow} to ${endRow} of ${rows.length} rows${ofPage}`;
        firstPageBtn.disabled = page <= 1; prevPageBtn.disabled = page <= 1; nextPageBtn.disabled = page >= totalPages; lastPageBtn.disabled = page >= totalPages; pageNumberInput.value = page; pageNumberInput.disabled = totalPages <= 1;
    }

    // --- Scroll Synchronization Logic ---
    function synchronizeScrollbars() {
        requestAnimationFrame(() => {
            const tableWidth = table.offsetWidth;
            topScrollContent.style.width = `${tableWidth}px`;
            const syncScroll = (event) => {
                const source = event.target;
                const target = (source === topScrollContainer) ? tableWrapper : topScrollContainer;
                if (target.scrollLeft !== source.scrollLeft) { target.scrollLeft = source.scrollLeft; }
            };
            topScrollContainer.removeEventListener('scroll', syncScroll); tableWrapper.removeEventListener('scroll', syncScroll);
            topScrollContainer.addEventListener('scroll', syncScroll, { passive: true }); tableWrapper.addEventListener('scroll', syncScroll, { passive: true });
        });
    }

    // --- Assemble the Final Structure ---
    container.appendChild(paginationContainer);
    tableWrapper.appendChild(table);
    tableContainerWrapper.appendChild(topScrollContainer);
    tableContainerWrapper.appendChild(tableWrapper);
    container.appendChild(tableContainerWrapper);
    const footer = document.createElement('div');
    footer.className = 'results-footer';
    footer.textContent = `${total.toLocaleString()} result${total !== 1 ? 's' : ''}`;
    container.appendChild(footer);

    // --- Initial Render ---
    renderTablePage(1);

    // --- Initial Scroll Sync & Width Adjust---
    setTimeout(() => {
        synchronizeScrollbars();
    }, 50);
    window.addEventListener('resize', synchronizeScrollbars);
    // TODO: Need cleanup for the resize handler

    return container;
}

/**
 * Set up export buttons for the results (Original Version)
 */
function setupExportButtons(results) {
    const exportJsonBtn = document.getElementById('export-json-btn');
    const exportXlsxBtn = document.getElementById('export-xlsx-btn'); // Get the new button
    const copyResultsBtn = document.getElementById('copy-results-btn');
    const executionId = config.executionId; // Get execution ID from global config

    const isTableData = results && results.fields && Array.isArray(results.fields) && results.rows && Array.isArray(results.rows);
    const canExportOrCopy = results !== null && results !== undefined;

    // JSON Export
    if (exportJsonBtn) {
        exportJsonBtn.disabled = !canExportOrCopy;
        // a table result is written by the server, every row (the page holds only the first rows)
        exportJsonBtn.onclick = !canExportOrCopy ? null : isTableData
            ? () => { window.location.href = `/api/query/execution/${encodeURIComponent(executionId)}/export/json`; }
            : () => exportData(results, `splunk_query_results_${executionId}.json`, 'application/json');
    }

    // Excel export: the server writes the workbook (values as text, every row)
    if (exportXlsxBtn) {
        exportXlsxBtn.disabled = !isTableData;
        exportXlsxBtn.title = isTableData ? "" : "Excel export only available for table-formatted results";
        // When clicked, navigate the browser to the download endpoint
        exportXlsxBtn.onclick = isTableData ? () => {
            window.location.href = `/api/query/execution/${executionId}/export/xlsx`;
        } : null;
    }


    // Copy to Clipboard
    if (copyResultsBtn) {
        copyResultsBtn.disabled = !canExportOrCopy;
        copyResultsBtn.onclick = canExportOrCopy ? async () => {
            let text;
            if (isTableData) {
                // every row, as tab-separated text from the server
                try {
                    const r = await fetch(`/api/query/execution/${encodeURIComponent(executionId)}/export/tsv`);
                    if (!r.ok) throw new Error(`HTTP ${r.status}`);
                    text = await r.text();
                } catch (e) { showError(`Could not read the rows: ${e.message}`); return; }
            } else {
                text = typeof results === 'string' ? results : JSON.stringify(results, null, 2);
            }
            const success = await copyToClipboard(text);
            if (success) showSuccess('Results copied to clipboard');
            else showError('Failed to copy results');
        } : null;
    }
}

function exportData(data, filename, type) {
    const blobData = (typeof data === 'object' && type === 'application/json') ? JSON.stringify(data, null, 2) : data;
    const blob = new Blob([blobData], { type: type });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(link.href);
}

// A result cut at the web app's row cap (results.partial) gets a visible notice with both counts.
function partialResultsNotice(results) {
    if (!results || !results.partial) return null;
    const fetched = Number(results.total_count != null ? results.total_count : (results.rows || []).length);
    const expected = Number(results.expected_count || 0);
    const note = document.createElement('div');
    note.className = 'partial-results-notice';
    note.setAttribute('role', 'status');
    note.style.cssText = 'margin:0 0 0.6rem;padding:0.5rem 0.75rem;border:1px solid #e0a800;background:#fff3cd;color:#664d03;border-radius:4px;font-weight:600;';
    note.textContent = `Partial: ${fetched.toLocaleString()} of ${expected.toLocaleString()} rows (row cap reached; narrow the time range or query to see everything).`;
    return note;
}
})();
