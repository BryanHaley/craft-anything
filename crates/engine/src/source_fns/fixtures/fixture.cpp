namespace game {
struct Vec { int x, y; Vec(int a, int b) : x(a), y(b) {} bool operator==(const Vec& o) const { return x == o.x && y == o.y; } };
class Player {
public:
  Player();
  ~Player() {}
  int score() noexcept;
  template <typename T> T clamp(T v, T lo, T hi) { return v < lo ? lo : v > hi ? hi : v; }
  operator bool() const { return true; }
private:
  int path[4];
};
Player::Player() : path() {}
int Player::score() noexcept {
  auto f = [](int a) { return a * 2; };
  return f(3) + clamp(1, 0, 2) + clamp(1.0, 0.0, 2.0);
}
}
int helper(int);
int main() { game::Player p; return p.score() + helper(1); }
