import { defineExtension } from "@circulusd/pi-runtime";

export default defineExtension({
  id: "counter",
  patchableFields: { beforeModelRequest: ["payload"] },
  create() {
    let turns = 0;
    return {
      async beforeTurn() {
        turns += 1;
      },
      async beforeModelRequest(event) {
        return { payload: { original: event.request.payload, turns } };
      },
    };
  },
});
