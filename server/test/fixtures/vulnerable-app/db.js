const mongoose = require('mongoose');

module.exports = {
  query: async (sql, params) => {
    if (!params) return [{ id: 1, name: 'demo' }];
    return [{ id: 1, name: 'demo' }];
  },
  connection: mongoose.connection,
};
