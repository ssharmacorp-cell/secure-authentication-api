import { MongoClient } from "mongodb";
import { createApp } from "./app.js";

try {
  const client = new MongoClient(process.env.MONGODB_URI);
  const app = await createApp(client.db(), process.env.JWT_SECRET);
  const port = Number(process.env.PORT || 3000);
  app.listen(port, "127.0.0.1", (error) => {
    if (error) throw error;
    console.log("Listening on http://127.0.0.1:" + port);
  });
} catch {
  console.error("Startup failed. Check MongoDB and the settings in .env.");
  process.exit(1);
}
