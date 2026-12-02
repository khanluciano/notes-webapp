# Notes Web App

A note-taking web application built with Go. Users can create an account, log in, write and manage their own notes, and attach media files to them.

**Live demo:** https://notes-webapp-pquz.onrender.com/

> The demo runs on a free hosting tier, so the first load after a period of inactivity can take 30 seconds or more while the server wakes up.

## Features

- User authentication (register and log in)
- Create, view, edit, and delete personal notes
- Media uploads attached to notes, stored in Supabase Storage
- Data persisted in a PostgreSQL database
- Deployed live on Render

## Tech Stack

| Area | Technology |
| --- | --- |
| Language | Go |
| Database | PostgreSQL |
| File storage | Supabase Storage |
| Hosting | Render |
| Frontend | HTML, CSS |

## Getting Started

### Prerequisites

- Go (1.21 or newer recommended)
- A PostgreSQL database (local or hosted)
- A Supabase project with a storage bucket for media

### Run locally

1. Clone the repository:

   ```bash
   git clone https://github.com/khanluciano/notes-webapp.git
   cd notes-webapp
   ```

2. Create a `.env` file in the project root with your own values (never commit this file):

   ```env
   DATABASE_URL=postgres://user:password@localhost:5432/notes
   SUPABASE_URL=https://your-project.supabase.co
   SUPABASE_KEY=your-supabase-key
   SESSION_SECRET=a-long-random-string
   PORT=8080
   ```

3. Install dependencies and start the server:

   ```bash
   go mod download
   go run .
   ```

4. Open http://localhost:8080 in your browser.

## What I Learned

- Designing a relational schema in PostgreSQL and querying it from Go
- Implementing user authentication and protecting routes
- Handling file uploads and storing them in external object storage
- Deploying and configuring a web service on Render

## Future Improvements

- Search and tagging for notes
- Pagination for large note lists
- Automated tests

## Author

Silas Adeniyi
[LinkedIn](https://www.linkedin.com/in/silas-adeniyi) · [GitHub](https://github.com/khanluciano)
