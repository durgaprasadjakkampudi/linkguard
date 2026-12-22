const axios = require("axios");

const BASE_URL = "https://www.virustotal.com/api/v3";

const headers = () => ({
  "x-apikey": process.env.VT_API_KEY,
  "Content-Type": "application/x-www-form-urlencoded"
});

/**
 * Sleep utility
 */
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Convert URL to VT URL ID
 */
function getUrlId(url) {
  return Buffer
    .from(url)
    .toString("base64")
    .replace(/=/g, "");
}

/**
 * Submit URL for scan
 */
async function submitUrl(url) {
  const form = new URLSearchParams();
  form.append("url", url);

  const response = await axios.post(
    `${BASE_URL}/urls`,
    form,
    {
      headers: headers(),
      timeout: 15000
    }
  );

  return response.data.data.id;
}

/**
 * Wait for analysis completion
 */
async function waitForCompletion(
  analysisId,
  maxAttempts = 10,
  interval = 3000
) {

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {

    const result = await axios.get(
      `${BASE_URL}/analyses/${analysisId}`,
      {
        headers: headers(),
        timeout: 15000
      }
    );

    const status =
      result.data.data.attributes.status;

    if (status === "completed") {
      return result.data.data;
    }

    await sleep(interval);
  }

  throw new Error(
    "VirusTotal analysis timeout."
  );
}

/**
 * Get final URL report
 */
async function getUrlReport(url) {

  const urlId = getUrlId(url);

  const response = await axios.get(
    `${BASE_URL}/urls/${urlId}`,
    {
      headers: headers(),
      timeout: 15000
    }
  );

  return response.data.data.attributes;
}

/**
 * Main scan function
 */
async function scanUrl(url) {

  try {

    if (!process.env.VT_API_KEY) {
      throw new Error(
        "VirusTotal API key missing."
      );
    }

    // Step 1
    const analysisId =
      await submitUrl(url);

    // Step 2
    await waitForCompletion(
      analysisId
    );

    // Step 3
    const report =
      await getUrlReport(url);

    const stats =
      report.last_analysis_stats || {};

    return {
      success: true,

      malicious:
        stats.malicious || 0,

      suspicious:
        stats.suspicious || 0,

      harmless:
        stats.harmless || 0,

      undetected:
        stats.undetected || 0,

      timeout:
        stats.timeout || 0,

      reputation:
        report.reputation || 0,

      categories:
        report.categories || {},

      scanDate:
        report.last_analysis_date || null,

      stats,

      engines:
        report.last_analysis_results || {}
    };

  } catch (error) {

    if (
      error.response &&
      error.response.status === 429
    ) {
      throw new Error(
        "VirusTotal quota exceeded."
      );
    }

    if (
      error.response &&
      error.response.status === 401
    ) {
      throw new Error(
        "Invalid VirusTotal API key."
      );
    }

    if (
      error.response &&
      error.response.status === 403
    ) {
      throw new Error(
        "VirusTotal access denied."
      );
    }

    throw new Error(
      error.message ||
      "VirusTotal scan failed."
    );
  }
}

module.exports = scanUrl;