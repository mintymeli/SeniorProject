
# PhishCatcher

## Overview:

PhishCatcher is a Chrome extension designed to help users identify potentially suspicious or malicious emails in Gmail. It analyzes email content, links, and attachment hashes using external threat intelligence services to provide users with information that may help them recognize phishing threats. 

## Features:

- Analyzes emails directly within Gmail
- Extracts and analyzes URLs found in email content
- Checks URLs against threat intelligence services
- Analyzes attachment hashes when available 
- Displays analysis results in a user-friendly interface

## Requirements:

- Google Chrome
- A Gmail account that has been added as a test user for this project-
- Stable Internet connection
- Visual Studio Code (used to open the project and copy the Extension folder path)
- uv (installed in step 1 below)
- The `.env` file with API keys

### 1. Install uv 
Open a terminal in VS Code (Terminal > New Terminal) and run:

```
winget install --id=astral-sh.uv -e
```

Then **close and reopen VS Code**, and check that it worked:

```
uv --version
```

(Mac/Linux: `curl -LsSf https://astral.sh/uv/install.sh | sh`)

### 2. Open the project
In VS Code, open the folder that contains both the `backend` and `Extension` folders (File > Open Folder).


## How to Run

### Backend

1. In the terminal, go into the backend folder:
   ```
   cd Senior-Project
   cd backend
   ```
2. Install the dependencies:
   ```
   uv sync
   ```
3. Start the server:
   ```
   uv run main.py
   ```
4. The first run downloads a ~250 MB model, so it can take a few minutes. It is running when you see:
   ```
   INFO:     Application startup complete.
   INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
   ```
5. Leave this terminal open while using the extension.

### Chrome Extension

1. In VS Code, right-click the **Extension** folder (the one that contains `manifest.json`) and choose **Copy Path**.
2. In Chrome, go to `chrome://extensions/`.
3. Turn on **Developer mode** (top right).
4. Click **Load unpacked** (top left), paste the copied path into the folder box, and click **Select Folder**.
5. PhishCatcher should now appear in the list. If it does not respond later, click its reload icon.

### Using PhishCatcher

1. With the backend running, open Gmail and open any email.
2. Click the **Analyze Email** button at the top middle of the page.
3. The first time, sign in with your Google account and allow access.
4. The analysis panel opens on the right with the Findings, Headers, and What to do tabs.
