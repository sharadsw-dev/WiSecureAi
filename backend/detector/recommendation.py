class RecommendationEngine:

    def recommend(self, networks, risks):

        if not networks:
            return None

        best_network = None
        best_score = float("inf")

        for network, risk in zip(networks, risks):

            score = risk["score"]

            # If the score is lower, choose this network.
            # If the score is equal, choose the stronger signal.
            if (
                best_network is None
                or score < best_score
                or (
                    score == best_score
                    and network.signal > best_network.signal
                )
            ):
                best_network = network
                best_score = score

        return best_network