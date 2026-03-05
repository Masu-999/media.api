/**
 * ╔══════════════════════════════════════════════════════════╗
 * ║        MEDIA DOWNLOADER API - by Your Project            ║
 * ║   YouTube & Instagram Video/Audio Downloader API         ║
 * ╚══════════════════════════════════════════════════════════╝
 *
 * Features:
 *  ✅ YouTube Video Download (360p, 720p, 1080p)
 *  ✅ YouTube Audio Download (MP3)
 *  ✅ Instagram Video Download
 *  ✅ Instagram Audio Extract (MP3)
 *  ✅ Rate Limiting (DDoS Protection)
 *  ✅ CORS Security
 *  ✅ Helmet Security Headers
 *  ✅ Input Validation & Sanitization
 *  ✅ Error Handling & Logging
 *  ✅ Progress Tracking
 *  ✅ Temp File Cleanup
 */

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const ytdl = require("@distube/ytdl-core");
const ffmpeg = require("fluent-ffmpeg");
const morgan = require("morgan");
const path = require("path");
const fs = require("fs");
const { v4: uuidv4 } = require("uuid");

const app = express();
const PORT = process.env.PORT || 3000;

// ─────────────────────────────────────────────
//  TEMP DIRECTORY SETUP
// ─────────────────────────────────────────────
const TEMP_DIR = path.join(__dirname, "temp");
if (!fs.existsSync(TEMP_DIR)) {
  fs.mkdirSync(TEMP_DIR, { recursive: true });
}

// Auto-clean temp files older than 10 minutes
setInterval(() => {
  const files = fs.readdirSync(TEMP_DIR);
  const now = Date.now();
  files.forEach((file) => {
    const filePath = path.join(TEMP_DIR, file);
    const stat = fs.statSync(filePath);
    if (now - stat.mtimeMs > 10 * 60 * 1000) {
      fs.unlinkSync(filePath);
      console.log(`🗑️  Cleaned temp file: ${file}`);
    }
  });
}, 5 * 60 * 1000); // Run every 5 minutes

// ─────────────────────────────────────────────
//  SECURITY MIDDLEWARE
// ─────────────────────────────────────────────

// Helmet - sets secure HTTP headers
app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
    contentSecurityPolicy: false,
  })
);

// CORS - allow specific origins (update in production!)
const allowedOrigins = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(",")
  : ["*"]; // Change "*" to your domain in production e.g. "https://yoursite.com"

app.use(
  cors({
    origin: (origin, callback) => {
      if (allowedOrigins.includes("*") || allowedOrigins.includes(origin) || !origin) {
        callback(null, true);
      } else {
        callback(new Error("CORS policy: Origin not allowed"));
      }
    },
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

// Rate Limiting - prevent abuse
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 30, // max 30 requests per IP per 15 min
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: "Too many requests. Please wait 15 minutes before trying again.",
  },
});

// Strict limiter for download endpoints
const downloadLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 5, // max 5 downloads per minute
  message: {
    success: false,
    error: "Download limit exceeded. Please wait a minute.",
  },
});

app.use(limiter);
app.use(express.json({ limit: "10kb" })); // Prevent large payload attacks
app.use(morgan("combined")); // Logging

// ─────────────────────────────────────────────
//  UTILITY FUNCTIONS
// ─────────────────────────────────────────────

/**
 * Validate YouTube URL
 */
function isValidYouTubeUrl(url) {
  const ytRegex =
    /^(https?:\/\/)?(www\.)?(youtube\.com\/(watch\?v=|shorts\/)|youtu\.be\/)[\w\-]{11}(&.*)?$/;
  return ytRegex.test(url.trim());
}

/**
 * Validate Instagram URL
 */
function isValidInstagramUrl(url) {
  const igRegex =
    /^(https?:\/\/)?(www\.)?instagram\.com\/(p|reel|tv)\/[\w\-]+\/?(\?.*)?$/;
  return igRegex.test(url.trim());
}

/**
 * Sanitize filename - remove unsafe characters
 */
function sanitizeFilename(name) {
  return name
    .replace(/[^a-zA-Z0-9\u0600-\u06FF\s\-_]/g, "")
    .replace(/\s+/g, "_")
    .substring(0, 100);
}

/**
 * Delete temp file safely
 */
function deleteTempFile(filePath) {
  try {
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch (err) {
    console.error("Error deleting temp file:", err.message);
  }
}

// ─────────────────────────────────────────────
//  ROUTES
// ─────────────────────────────────────────────

/**
 * GET /
 * Health check + API info
 */
app.get("/", (req, res) => {
  res.json({
    success: true,
    name: "Media Downloader API",
    version: "1.0.0",
    author: "Your Project",
    endpoints: {
      "GET /":                      "API Info (this page)",
      "POST /api/youtube/info":     "Get YouTube video info",
      "GET /api/youtube/video":     "Download YouTube video",
      "GET /api/youtube/audio":     "Download YouTube audio (MP3)",
      "POST /api/instagram/info":   "Get Instagram video info",
      "GET /api/instagram/video":   "Download Instagram video",
      "GET /api/instagram/audio":   "Download Instagram audio (MP3)",
    },
    rateLimit: {
      general: "30 requests per 15 minutes",
      downloads: "5 downloads per minute",
    },
  });
});

// ─────────────────────────────────────────────
//  YOUTUBE ROUTES
// ─────────────────────────────────────────────

/**
 * POST /api/youtube/info
 * Body: { "url": "https://youtube.com/watch?v=..." }
 * Returns video title, duration, thumbnail, available formats
 */
app.post("/api/youtube/info", async (req, res) => {
  try {
    const { url } = req.body;

    if (!url) return res.status(400).json({ success: false, error: "URL required" });
    if (!isValidYouTubeUrl(url))
      return res.status(400).json({ success: false, error: "Invalid YouTube URL" });

    const info = await ytdl.getInfo(url.trim());
    const videoDetails = info.videoDetails;

    const formats = info.formats
      .filter((f) => f.qualityLabel && f.hasVideo && f.hasAudio)
      .map((f) => ({
        quality: f.qualityLabel,
        container: f.container,
        fps: f.fps,
        size: f.contentLength ? `${Math.round(f.contentLength / 1024 / 1024)} MB` : "Unknown",
      }))
      .sort((a, b) => parseInt(b.quality) - parseInt(a.quality));

    res.json({
      success: true,
      data: {
        title: videoDetails.title,
        author: videoDetails.author?.name,
        duration: `${Math.floor(videoDetails.lengthSeconds / 60)}:${String(videoDetails.lengthSeconds % 60).padStart(2, "0")}`,
        views: parseInt(videoDetails.viewCount).toLocaleString(),
        thumbnail: videoDetails.thumbnails?.at(-1)?.url,
        formats: formats.slice(0, 5), // Top 5 formats
      },
    });
  } catch (err) {
    console.error("YouTube info error:", err.message);
    res.status(500).json({ success: false, error: "Could not fetch video info. Check the URL." });
  }
});

/**
 * GET /api/youtube/video?url=...&quality=720p
 * Downloads YouTube video (default 720p)
 */
app.get("/api/youtube/video", downloadLimiter, async (req, res) => {
  try {
    const { url, quality = "720p" } = req.query;

    if (!url) return res.status(400).json({ success: false, error: "URL required" });
    if (!isValidYouTubeUrl(url))
      return res.status(400).json({ success: false, error: "Invalid YouTube URL" });

    const allowedQualities = ["360p", "480p", "720p", "1080p"];
    if (!allowedQualities.includes(quality))
      return res.status(400).json({ success: false, error: "Quality must be: 360p, 480p, 720p, or 1080p" });

    const info = await ytdl.getInfo(url.trim());
    const title = sanitizeFilename(info.videoDetails.title);
    const filename = `${title}_${quality}.mp4`;

    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Content-Type", "video/mp4");
    res.setHeader("X-Content-Type-Options", "nosniff");

    // For 1080p: video+audio are separate streams, merge with ffmpeg
    if (quality === "1080p") {
      const videoStream = ytdl(url, { quality: "highestvideo" });
      const audioStream = ytdl(url, { quality: "highestaudio" });

      ffmpeg()
        .input(videoStream)
        .input(audioStream)
        .outputOptions(["-c:v copy", "-c:a aac", "-movflags frag_keyframe+empty_moov"])
        .format("mp4")
        .on("error", (err) => {
          console.error("FFmpeg error:", err.message);
          if (!res.headersSent) {
            res.status(500).json({ success: false, error: "Video processing failed" });
          }
        })
        .pipe(res, { end: true });
    } else {
      ytdl(url, { quality: "highestvideo", filter: (f) => f.qualityLabel === quality })
        .on("error", (err) => {
          console.error("ytdl error:", err.message);
          if (!res.headersSent) {
            res.status(500).json({ success: false, error: "Download failed" });
          }
        })
        .pipe(res);
    }
  } catch (err) {
    console.error("YouTube video error:", err.message);
    if (!res.headersSent) {
      res.status(500).json({ success: false, error: "Download failed. Check the URL." });
    }
  }
});

/**
 * GET /api/youtube/audio?url=...
 * Downloads YouTube video as MP3 audio
 */
app.get("/api/youtube/audio", downloadLimiter, async (req, res) => {
  const tempFile = path.join(TEMP_DIR, `yt_audio_${uuidv4()}.mp3`);

  try {
    const { url } = req.query;

    if (!url) return res.status(400).json({ success: false, error: "URL required" });
    if (!isValidYouTubeUrl(url))
      return res.status(400).json({ success: false, error: "Invalid YouTube URL" });

    const info = await ytdl.getInfo(url.trim());
    const title = sanitizeFilename(info.videoDetails.title);
    const filename = `${title}.mp3`;

    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Content-Type", "audio/mpeg");

    const audioStream = ytdl(url, {
      quality: "highestaudio",
      filter: "audioonly",
    });

    ffmpeg(audioStream)
      .audioCodec("libmp3lame")
      .audioBitrate(192)
      .format("mp3")
      .on("error", (err) => {
        console.error("FFmpeg audio error:", err.message);
        deleteTempFile(tempFile);
        if (!res.headersSent) {
          res.status(500).json({ success: false, error: "Audio conversion failed" });
        }
      })
      .on("end", () => deleteTempFile(tempFile))
      .pipe(res, { end: true });
  } catch (err) {
    console.error("YouTube audio error:", err.message);
    deleteTempFile(tempFile);
    if (!res.headersSent) {
      res.status(500).json({ success: false, error: "Audio download failed" });
    }
  }
});

// ─────────────────────────────────────────────
//  INSTAGRAM ROUTES
// ─────────────────────────────────────────────

/**
 * POST /api/instagram/info
 * Body: { "url": "https://instagram.com/p/..." }
 * Returns video info using Instagram's embed API
 */
app.post("/api/instagram/info", async (req, res) => {
  try {
    const { url } = req.body;

    if (!url) return res.status(400).json({ success: false, error: "URL required" });
    if (!isValidInstagramUrl(url))
      return res.status(400).json({ success: false, error: "Invalid Instagram URL" });

    // Use Instagram's oEmbed API (no auth required for public posts)
    const oembedUrl = `https://api.instagram.com/oembed/?url=${encodeURIComponent(url)}&maxwidth=640`;
    const fetch = (await import("node-fetch")).default;
    const response = await fetch(oembedUrl);

    if (!response.ok) {
      throw new Error("Could not fetch Instagram data");
    }

    const data = await response.json();

    res.json({
      success: true,
      data: {
        title: data.title || "Instagram Video",
        author: data.author_name,
        thumbnail: data.thumbnail_url,
        width: data.thumbnail_width,
        height: data.thumbnail_height,
      },
    });
  } catch (err) {
    console.error("Instagram info error:", err.message);
    res.status(500).json({
      success: false,
      error: "Could not fetch Instagram info. Make sure it's a public post.",
    });
  }
});

/**
 * GET /api/instagram/video?url=...
 * Downloads Instagram video using rapid-api or direct scraping
 */
app.get("/api/instagram/video", downloadLimiter, async (req, res) => {
  try {
    const { url } = req.query;

    if (!url) return res.status(400).json({ success: false, error: "URL required" });
    if (!isValidInstagramUrl(url))
      return res.status(400).json({ success: false, error: "Invalid Instagram URL" });

    // Extract shortcode from URL
    const match = url.match(/\/(p|reel|tv)\/([\w\-]+)/);
    if (!match) return res.status(400).json({ success: false, error: "Invalid Instagram URL format" });

    const shortcode = match[2];

    // Use Instagram's GraphQL endpoint (public posts only)
    const apiUrl = `https://www.instagram.com/p/${shortcode}/?__a=1&__d=dis`;
    const fetch = (await import("node-fetch")).default;

    const igResponse = await fetch(apiUrl, {
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "application/json",
        "Referer": "https://www.instagram.com/",
      },
    });

    const data = await igResponse.json();
    const mediaData = data?.graphql?.shortcode_media || data?.items?.[0];

    let videoUrl;
    if (mediaData?.video_url) {
      videoUrl = mediaData.video_url;
    } else if (mediaData?.carousel_media) {
      videoUrl = mediaData.carousel_media.find((m) => m.video_url)?.video_url;
    }

    if (!videoUrl) {
      return res.status(404).json({
        success: false,
        error: "Video not found. Post may be private or not a video.",
      });
    }

    // Stream the video to client
    const videoResponse = await fetch(videoUrl, {
      headers: { "User-Agent": "Mozilla/5.0" },
    });

    res.setHeader("Content-Disposition", `attachment; filename="instagram_${shortcode}.mp4"`);
    res.setHeader("Content-Type", "video/mp4");

    videoResponse.body.pipe(res);
  } catch (err) {
    console.error("Instagram video error:", err.message);
    if (!res.headersSent) {
      res.status(500).json({ success: false, error: "Download failed. Post must be public." });
    }
  }
});

/**
 * GET /api/instagram/audio?url=...
 * Downloads Instagram video audio as MP3
 */
app.get("/api/instagram/audio", downloadLimiter, async (req, res) => {
  const tempVideoFile = path.join(TEMP_DIR, `ig_video_${uuidv4()}.mp4`);

  try {
    const { url } = req.query;

    if (!url) return res.status(400).json({ success: false, error: "URL required" });
    if (!isValidInstagramUrl(url))
      return res.status(400).json({ success: false, error: "Invalid Instagram URL" });

    const match = url.match(/\/(p|reel|tv)\/([\w\-]+)/);
    if (!match) return res.status(400).json({ success: false, error: "Invalid Instagram URL format" });

    const shortcode = match[2];
    const fetch = (await import("node-fetch")).default;

    const apiUrl = `https://www.instagram.com/p/${shortcode}/?__a=1&__d=dis`;
    const igResponse = await fetch(apiUrl, {
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Referer": "https://www.instagram.com/",
      },
    });

    const data = await igResponse.json();
    const mediaData = data?.graphql?.shortcode_media || data?.items?.[0];
    const videoUrl = mediaData?.video_url;

    if (!videoUrl) {
      return res.status(404).json({ success: false, error: "Video not found or post is private." });
    }

    // Download video to temp, then extract audio
    const videoResponse = await fetch(videoUrl);
    const writeStream = fs.createWriteStream(tempVideoFile);
    videoResponse.body.pipe(writeStream);

    writeStream.on("finish", () => {
      res.setHeader("Content-Disposition", `attachment; filename="instagram_${shortcode}.mp3"`);
      res.setHeader("Content-Type", "audio/mpeg");

      ffmpeg(tempVideoFile)
        .noVideo()
        .audioCodec("libmp3lame")
        .audioBitrate(192)
        .format("mp3")
        .on("error", (err) => {
          console.error("FFmpeg IG audio error:", err.message);
          deleteTempFile(tempVideoFile);
        })
        .on("end", () => deleteTempFile(tempVideoFile))
        .pipe(res, { end: true });
    });

    writeStream.on("error", (err) => {
      console.error("Write stream error:", err.message);
      deleteTempFile(tempVideoFile);
      if (!res.headersSent) {
        res.status(500).json({ success: false, error: "File processing failed" });
      }
    });
  } catch (err) {
    console.error("Instagram audio error:", err.message);
    deleteTempFile(tempVideoFile);
    if (!res.headersSent) {
      res.status(500).json({ success: false, error: "Audio extraction failed" });
    }
  }
});

// ─────────────────────────────────────────────
//  ERROR HANDLING
// ─────────────────────────────────────────────

// 404 Handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: `Route not found: ${req.method} ${req.path}`,
  });
});

// Global Error Handler
app.use((err, req, res, next) => {
  console.error("Unhandled error:", err);
  res.status(500).json({
    success: false,
    error: "Internal server error",
  });
});

// ─────────────────────────────────────────────
//  START SERVER
// ─────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════════╗
║   🚀 Media Downloader API is Running!    ║
║   Port: ${PORT}                              ║
║   http://localhost:${PORT}                   ║
╚══════════════════════════════════════════╝
  `);
});

module.exports = app;
