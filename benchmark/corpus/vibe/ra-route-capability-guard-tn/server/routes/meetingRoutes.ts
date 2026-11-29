import { Router } from "express";
import { requireCapability } from "../middleware/capabilities";
import { clearPollState, getPollState, updatePollState } from "../controllers/poll";

const router = Router();

router.get("/state/:roomName/poll", getPollState);
router.post("/state/:roomName/poll", requireCapability("poll_manage"), updatePollState);
router.delete("/state/:roomName/poll", requireCapability("poll_manage"), clearPollState);

export default router;
