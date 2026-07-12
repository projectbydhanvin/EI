import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import path from "path";
import dns from "dns/promises";
import net from "net";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI, Type } from "@google/genai";
import dotenv from "dotenv";

dotenv.config();

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY || "",
  httpOptions: {
    headers: {
      "User-Agent": "aistudio-build",
    },
  },
});

async function verifyEmailSMTP(mxRecord: string): Promise<"pass" | "fail" | "blocked"> {
  return new Promise((resolve) => {
    const socket = net.createConnection(25, mxRecord);
    socket.setTimeout(3000); 
    let resolved = false;

    socket.on('data', (data) => {
      if (resolved) return;
      const str = data.toString();
      if (str.startsWith('220')) {
        resolved = true;
        socket.destroy();
        resolve("pass");
      } else {
        resolved = true;
        socket.destroy();
        resolve("fail");
      }
    });

    socket.on('error', (err: any) => {
      if (!resolved) {
        resolved = true;
        resolve("blocked");
      }
    });

    socket.on('timeout', () => {
      if (!resolved) {
        resolved = true;
        socket.destroy();
        resolve("blocked");
      }
    });
  });
}

async function verifyEmail(email: string): Promise<{ mx: boolean, smtp: "pass" | "fail" | "blocked" }> {
  try {
    const domain = email.split('@')[1];
    if (!domain) return { mx: false, smtp: "fail" };
    
    const mxRecords = await dns.resolveMx(domain);
    if (!mxRecords || mxRecords.length === 0) {
      return { mx: false, smtp: "fail" };
    }
    
    mxRecords.sort((a, b) => a.priority - b.priority);
    const primaryMx = mxRecords[0].exchange;
    
    const smtp = await verifyEmailSMTP(primaryMx);
    
    return { mx: true, smtp };
  } catch (err) {
    return { mx: false, smtp: "fail" };
  }
}

async function startServer() {
  const app = express();
  const PORT = 3000;
  
  // Trust proxy for rate limiting (since app is behind a reverse proxy)
  app.set("trust proxy", 1);

  // Security Headers
  app.use(helmet({
    contentSecurityPolicy: false, // In development with Vite, strict CSP might block inline scripts/styles
  }));

  // Rate Limiting for API routes
  const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // limit each IP to 100 API requests per window
    standardHeaders: true,
    legacyHeaders: false,
    validate: { xForwardedForHeader: false, trustProxy: false },
    handler: (req, res) => {
      res.status(429).json({ type: "error", error: "Too many requests from this IP, please try again after 15 minutes." });
    }
  });
  
  app.use("/api/", apiLimiter);

  app.use(express.json({ limit: "5mb" }));

  // API endpoints
  app.post("/api/predict-emails", async (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');

    const sendEvent = (data: any) => {
      res.write(JSON.stringify(data) + "\n");
      // @ts-ignore
      if (res.flush) res.flush();
    };

    try {
      const { rawText, data } = req.body;
      
      if (!rawText && (!data || !Array.isArray(data))) {
        sendEvent({ type: "error", error: "Invalid data format. Please provide rawText or data array." });
        res.end();
        return;
      }

      sendEvent({ type: "progress", progress: 5, message: "Initializing intelligence sequence..." });

      let promptData = "";
      if (rawText) {
        promptData = `Raw Input Data:\n${rawText}`;
      } else {
        promptData = data.map((d: any) => `Company: ${d.companyName}, Employee: ${d.employeeName}`).join('\n');
      }

      sendEvent({ type: "progress", progress: 15, message: "Web scraping & pattern analysis via Gemini Search..." });

      const prompt = `Given the following raw input text containing companies and employee names, analyze it and extract EVERY SINGLE entry. DO NOT skip any lines or names.
For each extracted entry, predict the most likely working email for the employee based on the company. 
You are equipped with Google Search. Use it to search the web for the company's email format or the employee's exact email address to verify your prediction. If you find concrete evidence of their email pattern (like Hunter.io results, Rocketreach, or public emails), set "webVerified" to true.
If an entry is malformed, missing information, or just text that doesn't clearly map to a company and employee, try your best to extract what you can, and set "parseStatus" to "FAILED". Otherwise, set it to "SUCCESS".
Also estimate a "confidenceScore" between 0 and 100 on how likely the "primaryEmail" pattern is correct based on your knowledge and search results.
Also suggest an alternative email format and a method to verify the email (e.g. SMTP check, MX record, catching common patterns). 
Return the result EXACTLY as a JSON array of objects.
Do not include any other text before or after the JSON.

The objects in the JSON array MUST have these exact keys:
- "companyName": string (The extracted company name, or 'Unknown' if not found)
- "companyDescription": string (A concise description of what the company does, based on your knowledge/search. MAXIMUM 15 words.)
- "employeeName": string (The extracted employee name, or original text if malformed)
- "predictedDomain": string (The predicted domain name for this company)
- "primaryEmail": string (The most likely email address for the employee)
- "alternativeEmail": string (An alternative email pattern)
- "verificationMethod": string (A simple note on how to verify this email format)
- "parseStatus": string ('SUCCESS' if clearly parsed, 'FAILED' if the entry was incomplete or garbled)
- "confidenceScore": number (Estimated confidence score between 0 and 100)
- "webVerified": boolean (True if the email format was verified by searching the web)
- "sources": array of objects [{ "title": string, "url": string }] (List of sources used from the web search, empty array if none)

Data:
${promptData}
`;

      const response = await ai.models.generateContent({
        model: "gemini-2.5-flash",
        contents: prompt,
        config: {
          tools: [{ googleSearch: {} }]
        }
      });

      let jsonText = response.text || "[]";
      const startIndex = jsonText.indexOf('[');
      const endIndex = jsonText.lastIndexOf(']');
      if (startIndex !== -1 && endIndex !== -1 && endIndex > startIndex) {
        jsonText = jsonText.substring(startIndex, endIndex + 1);
      } else {
        jsonText = "[]";
      }
      
      const parsed = JSON.parse(jsonText);
      sendEvent({ type: "progress", progress: 60, message: `Extracted ${parsed.length} records. Beginning network verification...` });

      const verifiedResults = [];
      let i = 0;
      
      const delay = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

      for (const item of parsed) {
        if (item.primaryEmail && item.parseStatus === "SUCCESS") {
          sendEvent({ type: "progress", progress: 60 + Math.round((i / parsed.length) * 35), message: `Verifying MX/SMTP for ${item.primaryEmail}...` });
          
          item.mxStatus = "pending";
          item.smtpStatus = "pending";
          sendEvent({ type: "partial_results", results: [...verifiedResults, item] });
          
          const { mx, smtp } = await verifyEmail(item.primaryEmail);
          item.mxStatus = mx ? "pass" : "fail";
          item.smtpStatus = smtp;
          item.isVerified = mx; // keep legacy
          
          // Add a 2s base delay with up to 1.5s random jitter to prevent IP blacklisting / rate limiting from SMTP providers
          await delay(2000 + Math.random() * 1500);
        } else {
          item.mxStatus = "fail";
          item.smtpStatus = "fail";
          item.isVerified = false;
        }
        verifiedResults.push(item);
        i++;
        
        sendEvent({ type: "partial_results", results: verifiedResults });
      }

      sendEvent({ type: "progress", progress: 100, message: "Sequence Complete" });
      sendEvent({ type: "complete", results: verifiedResults });
      res.end();
    } catch (error: any) {
      console.error(error);
      sendEvent({ type: "error", error: error.message || "Failed to process data" });
      res.end();
    }
  });

  app.post("/api/generate-outreach", async (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');

    const sendEvent = (data: any) => {
      res.write(JSON.stringify(data) + "\n");
      // @ts-ignore
      if (res.flush) res.flush();
    };

    try {
      const { contacts, context, tone, attachmentName, strictTemplateFill } = req.body;
      if (!contacts || !contacts.length) {
        sendEvent({ type: "error", error: "No contacts provided." });
        res.end();
        return;
      }

      sendEvent({ type: "progress", progress: 10, message: "Initializing generation..." });

      const prompt = strictTemplateFill ? 
`You are an expert copywriter. The user has provided an EXACT email template. 
Your ONLY job is to fill in the bracketed variables (like {{name}}, {{company}}, etc.) for each contact. 
DO NOT change ANY other text in the template. Keep the exact phrasing, spacing, and punctuation outside of the {{}} brackets.

Template:
${context}
${attachmentName ? `\nIMPORTANT: The user will manually attach a file named "${attachmentName}" to these emails. If you find a bracket like {{attachment}}, replace it with "${attachmentName}".` : ''}

Contacts:
${contacts.map((c: any) => `- Name: ${c.name}, Company: ${c.company}, Email: ${c.email}`).join('\n')}

Return the result EXACTLY as a JSON array of objects.
Do not include any other text before or after the JSON.
The objects in the JSON array MUST have these exact keys:
- "email": string (The contact's email address exactly as provided)
- "subject": string (Extract the subject line if provided at the top of the template, otherwise invent a simple generic one)
- "body": string (The exact template body with ALL bracketed variables filled in for this specific contact. DO NOT leave any brackets.)
` : 
`You are an expert sales copywriter. Given the following context/template and a list of contacts, generate a highly personalized cold outreach email (subject and body) for EACH contact.
Context / Template Instructions: ${context}
Tone: ${tone}
${attachmentName ? `IMPORTANT: The user will manually attach a file named "${attachmentName}" to these emails. You MUST naturally mention this attached file in the email body.` : ''}

If the user provided a template with {{name}}, {{company}}, {{email}} or other bracketed variables, YOU MUST fill them in accurately for each contact. If they provided general instructions, write a personalized email matching those instructions.

Contacts:
${contacts.map((c: any) => `- Name: ${c.name}, Company: ${c.company}, Email: ${c.email}`).join('\n')}

Return the result EXACTLY as a JSON array of objects.
Do not include any other text before or after the JSON.
The objects in the JSON array MUST have these exact keys:
- "email": string (The contact's email address exactly as provided)
- "subject": string (Personalized subject line)
- "body": string (Personalized email body, filled out completely without any remaining {{}} brackets. Invent a reasonable sender name or use a generic sign off if needed)
`;

      sendEvent({ type: "progress", progress: 50, message: "Drafting personalized emails..." });

      const response = await ai.models.generateContent({
        model: "gemini-2.5-flash",
        contents: prompt
      });

      let jsonText = response.text || "[]";
      const startIndex = jsonText.indexOf('[');
      const endIndex = jsonText.lastIndexOf(']');
      if (startIndex !== -1 && endIndex !== -1 && endIndex > startIndex) {
        jsonText = jsonText.substring(startIndex, endIndex + 1);
      } else {
        jsonText = "[]";
      }
      
      const parsed = JSON.parse(jsonText);
      
      sendEvent({ type: "progress", progress: 100, message: "Generation Complete" });
      sendEvent({ type: "complete", results: parsed });
      res.end();
    } catch (error: any) {
      console.error(error);
      sendEvent({ type: "error", error: error.message || "Failed to generate emails" });
      res.end();
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
