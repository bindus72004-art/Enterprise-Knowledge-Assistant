# Enterprise RAG & Secure Compliance Document Management System

A production-grade, highly secure **Retrieval-Augmented Generation (RAG) Platform** designed for corporate oversight, compliance management, and reference manual vector search. Built with a full-stack **React-Vite SPA** front-end, an **Express.js** backend, and integrated with the state-of-the-art **Google GenAI SDK** for vector embeddings and text generation.

---

## 🛠️ Technology Stack Breakdown

This system is built using optimized modern software engineering paradigms:

### Frontend (Client-side)
*   **React 18 & TypeScript**: Strongly typed component architecture for robust code-quality and safety.
*   **Vite**: Next-generation bundler with ultra-fast compile and hot reload integration.
*   **Tailwind CSS**: A modern utility-first stylesheet for crafting a luxury, dark-mode cosmic aesthetic with high visual contrast.
*   **Framer Motion**: Smooth, micro-interactive transitions, modal entrances, and layout-shifting animations.
*   **Lucide React**: Exquisite, ultra-consistent SVG vector iconography.

### Backend (Server-side)
*   **Node.js & Express.js**: High-throughput REST API serving document management, authentication, passkey generator, and compliance auditing logs.
*   **Vector Database Engine (In-Memory JSON Store with Disk-Sync)**: `db.json` functions as a lightweight Document-oriented ledger storing structural logs, credentials, chunks, and high-dimensional 768-float embeddings.

### Artificial Intelligence & Cognitive Layer (RAG Engine)
*   **Google GenAI SDK (`@google/genai`)**:
    *   **Embeddings**: Powered by `gemini-embedding-2-preview` which converts structured text segments into 768-dimensional mathematical vector coordinates.
    *   **Generation**: Models summarize, synthesize, and answer natural language inquiries using retrieved document chunks.
*   **Cosine Similarity Resolver**: A mathematically-pure native vector-matching function built into the server to range-scale compliance contexts between `[0, 1]`.

---

## 🧭 Architecture Flow: How Everything Connects (RAG Pipeline)

When a user interacts with the app, the system runs a standard enterprise-grade **RAG (Retrieval-Augmented Generation)** loop to avoid AI hallucinations:

```
[ Documents Uploaded ] ──> [ Chunks Extraction (200-word blocks) ]
                                      │
                                      ▼
                             [ Google GenAI SDK ]
                                      │
                        (gemini-embedding-2-preview)
                                      │
                                      ▼
                        [ 768-Dimensional Vector ] ──> Saved in [ db.json ]
                                                                   │
┌─────────────────────────────── CHAT QUERY LOOP ──────────────────────────┘
│
▼
[ User Prompts Chat ]
      │
      ├────────────────────────> [ Vector Embed of Query ]
      │                                    │
      │                                    ▼
      │                          [ Cosine Similarity Match ]
      │                                    │
      │                                    ▼
      │                          [ Top-K Context Blocks ]
      │                                    │
      ▼                                    ▼
[ Gemini Generation ] <───────── [ Injected System Prompt ]
      │
      ▼
[ Hallucination-Free Synthesis Answer ]
```

### Step-by-Step Execution:
1.  **Ingestion & Chunking**: When compliance PDFs, general manuals, or policy files are uploaded, the backend splits them into clean, overlapping content paragraphs (approx. 200–500 words per block) to retain cohesive context.
2.  **Vectorization**: Each paragraph is converted into a 768-dimensional float array using the **Google Embedding API** and stored alongside metadata (uploader, category, timestamp) in the server filesystem ledger.
3.  **Semantic Match Retrieval**: When a user queries the chatbot:
    *   The server generates a vector representing the query text.
    *   It calculates **Cosine Similarity** between the query vector and all indexed document chunks.
    *   The top matching sections are retrieved, filtered by category compliance constraints.
4.  **Context-Injected Generation**: A carefully constructed prompt merges the matched source text blocks with the user's query. This is dispatched to the Gemini engine, restricting it to respond *only* on the basis of verified corporate documentation (no out-of-bounds hallucinations).

---

## 🔒 Session Security, Onboarding, and Passkey System

A core feature of the application is the secure **onboarding protocol for Enterprise Representatives**:

*   **Admin-Initiated Invites**: System administrators generate unique, Cryptographically Secure Custom Passkeys inside their **Admin Panel**. Each passkey can carry a specific role and labels.
*   **Strict Single-Use Execution**: When an Enterprise Representative joins, they enter their designated passkey to complete safe registration. The moment they submit, the key status changes from `Active` to `Used` in the ledger.
*   **Automatic Account Association**: The passkey records the email address of the authenticated representative who claimed it.
*   **Dynamic Account Teardown**:
    *   **Auto-Deletion**: If an administrator revokes/deactivates a passkey from the system registry, the platform automatically purges the corresponding Enterprise Representative's user account from the live directory instantly. This maintains perfect directory cleanliness and voids stale session capabilities.
    *   **Manual Clear Controls**: Administrators also possess explicit **🗑️ Account Purge** buttons protected by iframe-safe double confirms to completely clear legacy accounts, preventing clutter on expired tokens or terminated contracts.

---

## 💾 Storage & Chat History

*   **Core Systems State**: All collections are tracked on the server to prevent accidental browser cache loss. This includes `users`, `passkeys`, `documents`, and `queryLogs`.
*   **Query Logs & Verification Auditing**: Each chat transaction logs the queried inputs, categories searched, similarity indices verified, and prompt timestamps. Administrators can audit these live logs to ensure strict compliance correctness.

---

## 🚀 Local Setup & Runway Deployment

### Prerequisites
*   Node.js v18 or later
*   NPM / Yarn package managers

### Installation
1.  Clone this directory repository.
2.  Install all packages inside the terminal:
    ```bash
    npm install
    ```
3.  Set up your Google GenAI API key in your environment file:
    Create a `.env` file at the root:
    ```env
    GEMINI_API_KEY=your_google_ai_studio_api_key_here
    JWT_SECRET=your_custom_jwt_payload_secret_here
    ```

### Running the Application Locally
*   **Development Mode**: Launches the Vite server with live Express proxy handlers on port 3000:
    ```bash
    npm run dev
    ```
*   **Production Compilation**: Compiles client bundle using Vite, bundles the Express server to `.cjs` with esbuild, and executes the compiled container bundle:
    ```bash
    npm run build
    npm run start
    ```

### Vercel Serverless Deployment
To deploy this system effortlessly on Vercel:
1.  Push the codebase to your GitHub repository.
2.  Configure your environment parameters (`GEMINI_API_KEY` and `JWT_SECRET`) in your Vercel Project Settings.
3.  Run the automated deployment hook. The `vercel.json` file handles serverless routing transparently.
